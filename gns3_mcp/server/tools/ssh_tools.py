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

import asyncio
import ipaddress
import json
import math
import os
import re
from typing import TYPE_CHECKING, Any, Dict, List
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx
from batch_models import (
    MAX_SSH_BATCH_DURATION_SECONDS,
    MAX_SSH_BATCH_OPERATIONS,
    MAX_SSH_BATCH_OUTPUT_BYTES,
    MAX_SSH_BATCH_TEXT_BYTES,
    MAX_SSH_COMMAND_BYTES,
    MAX_SSH_CONFIG_COMMANDS,
    MAX_SSH_CONFIG_LINE_BYTES,
    MAX_SSH_CONFIG_TOTAL_BYTES,
    MAX_SSH_NODE_NAME_CHARS,
    MAX_SSH_PATTERN_CHARS,
)
from error_utils import create_error_response, validation_error
from fastmcp import Context
from guest_secrets import (
    GuestSecretProviderError,
    is_valid_guest_secret_ref,
    resolve_guest_secret,
)
from models import ErrorCode
from mutation_policy import ensure_mutations_allowed, get_mutation_policy
from ssh_proxy_client import (
    SSH_PROXY_BUFFER_RESPONSE_MAX_BYTES,
    SSH_PROXY_COMMAND_RESPONSE_MAX_BYTES,
    SSH_PROXY_CONFIGURE_RESPONSE_MAX_BYTES,
    SSH_PROXY_HISTORY_RESPONSE_MAX_BYTES,
    SSH_PROXY_JOB_STATUS_RESPONSE_MAX_BYTES,
    SSH_PROXY_PING_RESPONSE_MAX_BYTES,
    SSH_PROXY_SESSION_STATUS_RESPONSE_MAX_BYTES,
    create_ssh_proxy_client,
    request_bounded_response_json,
)
from ssh_proxy_state import (
    cleanup_ssh_sessions_for_project,
    disconnect_ssh_proxy_session,
    recover_ssh_proxy_mapping,
    resolve_authorized_proxy_url,
    serialize_ssh_proxy_node,
    ssh_mapping_key,
)
from wait_utils import StateObservation, WaitAbort, wait_for_state

if TYPE_CHECKING:
    from interfaces import IAppContext


# SSH Proxy API URL (defaults to GNS3 host IP)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")

SSH_BATCH_OUTPUT_TRUNCATION_MARKER = "\n[SSH batch output truncated at 524288 UTF-8 bytes]\n"


def _guest_secret_transport_is_protected(proxy_url: str) -> bool:
    """Only permit guest credentials over verified TLS or a loopback socket."""
    try:
        parsed = urlsplit(proxy_url)
        host = parsed.hostname
        if parsed.scheme == "https" and host:
            return True
        if parsed.scheme != "http" or not host:
            return False
        if host.lower().rstrip(".") == "localhost":
            return True
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _known_session_conflict_payload(status_code: int, payload: Any) -> dict | None:
    """Map only fixed admission codes from an already bounded proxy response."""
    if status_code not in {409, 429, 503}:
        return None
    detail = payload.get("detail") if isinstance(payload, dict) else None
    error_code = detail.get("error_code") if isinstance(detail, dict) else None
    if error_code == "SSH_SESSION_BUSY":
        return {
            "error": "SSH session busy",
            "error_code": error_code,
            "details": "A command/configuration job is active for this node. Poll its job status before retrying.",
        }
    if error_code == "SSH_SESSION_CONFIG_MISMATCH":
        return {
            "error": "SSH session configuration mismatch",
            "error_code": error_code,
            "details": "This node name is already bound to different SSH settings. Set force=true to replace it.",
        }
    if status_code == 429 and error_code == "SSH_SESSION_LIMIT":
        return {
            "error": "SSH session quota reached",
            "error_code": error_code,
            "details": "The proxy has reached its configured SSH session limit.",
        }
    if status_code == 429 and error_code == "SSH_ACTIVE_JOB_LIMIT":
        return {
            "error": "SSH active-job quota reached",
            "error_code": error_code,
            "details": "The proxy has reached its configured active-job limit.",
        }
    if status_code == 503 and error_code == "SSH_PROXY_SHUTTING_DOWN":
        return {
            "error": "SSH proxy is shutting down",
            "error_code": error_code,
            "details": "The proxy is not accepting new SSH sessions or jobs.",
        }
    return None


def _is_safe_netmiko_expect_pattern(pattern: str) -> bool:
    """Mirror the proxy's conservative grammar for Netmiko's non-timeout matcher."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_SSH_PATTERN_CHARS:
        return False
    if any(char in pattern for char in ("\x00", "\r", "\n")):
        return False

    in_character_class = False
    escaped = False
    previous_atom = False
    previous_quantifier = False
    lazy_suffix = False
    quantifier_count = 0

    for char in pattern:
        if escaped:
            if in_character_class:
                if char.isalnum() and char not in "dDsSwW":
                    return False
            elif char.isdigit() or (char.isalpha() and char not in "dDsSwWbBAZ"):
                return False
            escaped = False
            previous_quantifier = False
            lazy_suffix = False
            previous_atom = not (not in_character_class and char in "bBAZ")
            continue

        if char == "\\":
            escaped = True
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
            continue

        if in_character_class:
            if char == "]":
                in_character_class = False
                previous_atom = True
                previous_quantifier = False
            continue

        if char == "[":
            in_character_class = True
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
        elif char in "()|{}":
            return False
        elif char in "^$":
            previous_atom = False
            previous_quantifier = False
            lazy_suffix = False
        elif char in "*+?":
            if char == "?" and previous_quantifier and not lazy_suffix:
                lazy_suffix = True
                previous_quantifier = False
                continue
            if quantifier_count or not previous_atom:
                return False
            quantifier_count += 1
            previous_atom = False
            previous_quantifier = True
            lazy_suffix = False
        else:
            previous_atom = True
            previous_quantifier = False
            lazy_suffix = False

    if escaped or in_character_class:
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def _bound_batch_output(result_data: Any, remaining_bytes: int) -> int:
    """Cap guest output returned by one MCP batch and report omitted bytes explicitly."""
    if not isinstance(result_data, dict) or not isinstance(result_data.get("output"), str):
        return 0
    output = result_data["output"]
    encoded = output.encode("utf-8", errors="replace")
    if len(encoded) <= remaining_bytes:
        result_data["output"] = encoded.decode("utf-8")
        return len(encoded)

    marker = SSH_BATCH_OUTPUT_TRUNCATION_MARKER.encode("utf-8")
    if remaining_bytes <= len(marker):
        result_data["output"] = ""
        result_data["output_omitted_due_to_batch_limit"] = True
        used = 0
    else:
        prefix = encoded[: remaining_bytes - len(marker)].decode("utf-8", errors="ignore")
        result_data["output"] = prefix + SSH_BATCH_OUTPUT_TRUNCATION_MARKER
        used = len(result_data["output"].encode("utf-8"))
    result_data["output_truncated"] = True
    return used


# ============================================================================
# Proxy URL Resolution
# ============================================================================


def _current_ssh_project_id(app: "IAppContext") -> str | None:
    project_id = getattr(app, "current_project_id", None)
    if not isinstance(project_id, str) or not project_id:
        return None
    try:
        normalized = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return None
    return normalized if normalized == project_id else None


async def _resolve_proxy_url(proxy: str) -> str:
    """Resolve a proxy ID through the validated, authenticated registry."""
    proxy_url, status = await resolve_authorized_proxy_url(proxy)
    if proxy_url is None:
        raise ValueError(f"Proxy registry resolution failed ({status})")
    return proxy_url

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
    except Exception:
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
    except Exception:
        return json.dumps(
            {
                "error": "Proxy resolution failed",
                "details": "The selected SSH proxy could not be resolved; inspect the approved proxy registry and connectivity.",
            },
            indent=2,
        )

    request_timeout = count * (timeout_seconds + 1) + 10
    async with create_ssh_proxy_client(timeout=request_timeout) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "POST",
                f"{proxy_url}/local/ping",
                max_bytes=SSH_PROXY_PING_RESPONSE_MAX_BYTES,
                json_body={"target": target, "count": count, "timeout_seconds": timeout_seconds},
            )
            if response_status == 200 and response_payload is not None:
                return json.dumps(response_payload, indent=2)
            details = (
                "The SSH proxy rejected the ping request."
                if isinstance(response_payload, dict)
                else "The SSH proxy returned an unexpected response."
            )
            if response_payload is None:
                details = "Proxy returned an unexpected response"
            return json.dumps(
                {"error": "Proxy ping failed", "http_status": response_status, "details": details},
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


@serialize_ssh_proxy_node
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

    The MCP batch resolves externally managed password/enable-secret references
    server-side immediately before calling this helper. Never expose the resolved
    values in prompts, logs, project documentation, or tool results.

    For isolated networks, pass a proxy_id obtained from query_resource("proxies://").

    Args:
        node_name: Node identifier
        device_dict: Netmiko configuration assembled internally from non-secret fields and mounted secrets
        persist: Deprecated compatibility flag; accepted but ignored by the proxy
        force: Explicitly recreate a session whose target/account/settings differ, or force a fresh connection
        proxy: Proxy to route through - "host" (default) or proxy_id from registry (v0.26.0)
        session_timeout: Session timeout in seconds (default: 4 hours = 14400) (v0.27.0)

    Returns:
        JSON with session_id, connected, device_type, proxy_url
    """
    project_id = _current_ssh_project_id(app)
    mapping_key = ssh_mapping_key(project_id, node_name)
    if mapping_key is None:
        return json.dumps(
            {"error": "Project scope required", "details": "Open or select a GNS3 project before configuring SSH."},
            indent=2,
        )
    if proxy != "host" and not _guest_secret_transport_is_protected(SSH_PROXY_URL):
        return json.dumps(
            {
                "error": "SSH proxy registry transport is not protected",
                "error_code": "SSH_SECRET_TRANSPORT_INSECURE",
                "details": "Resolve remote proxy IDs only through a verified HTTPS or loopback SSH_PROXY_URL endpoint.",
            },
            indent=2,
        )
    # Resolve proxy URL from proxy parameter
    try:
        proxy_url = await _resolve_proxy_url(proxy)
    except Exception:
        return json.dumps(
            {
                "error": "Proxy resolution failed",
                "details": "The selected SSH proxy could not be resolved; inspect the approved proxy registry and connectivity.",
                "suggestion": 'Check query_resource("proxies://") for available proxies',
            },
            indent=2,
        )

    if not _guest_secret_transport_is_protected(proxy_url):
        return json.dumps(
            {
                "error": "Guest secret transport is not protected",
                "error_code": "SSH_SECRET_TRANSPORT_INSECURE",
                "details": "Configure guest credentials only through a verified HTTPS proxy or a loopback proxy endpoint.",
            },
            indent=2,
        )

    previous_proxy_url, recovery_status = await recover_ssh_proxy_mapping(
        app, project_id, node_name
    )
    if recovery_status in {"ambiguous", "inventory_incomplete", "registry_unavailable", "registry_incomplete"}:
        return json.dumps(
            {
                "error": "SSH session ownership is unresolved",
                "error_code": recovery_status,
                "details": "The complete authorized proxy inventory did not identify one safe owner; no session was configured or disconnected.",
            },
            indent=2,
        )
    is_rebind = (
        previous_proxy_url is not None
        and previous_proxy_url.rstrip("/") != proxy_url.rstrip("/")
    )

    def with_rebind_context(
        result: dict[str, Any],
        *,
        previous_session_removed: bool,
        target_session_state: str,
    ) -> dict[str, Any]:
        if is_rebind:
            result.update(
                {
                    "status": "rebind_incomplete",
                    "previous_proxy_url": previous_proxy_url,
                    "requested_proxy_url": proxy_url,
                    "previous_proxy_session_removed": previous_session_removed,
                    "mapping_preserved": True,
                    "target_session_state": target_session_state,
                }
            )
        return result

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            previous_session_removed = False
            if is_rebind:
                try:
                    removed, teardown_status = await disconnect_ssh_proxy_session(
                        client,
                        previous_proxy_url,
                        node_name,
                        project_id=project_id,
                    )
                except Exception:
                    removed, teardown_status = False, "transport_error"
                if not removed:
                    return json.dumps(
                        {
                            "error": "SSH proxy rebind failed",
                            "status": "rebind_incomplete",
                            "stage": "previous_proxy_teardown",
                            "error_code": teardown_status,
                            "details": "The previous proxy did not confirm removal of this node's session; the target proxy was not configured.",
                            "previous_proxy_url": previous_proxy_url,
                            "requested_proxy_url": proxy_url,
                            "previous_proxy_session_removed": False,
                            "mapping_preserved": True,
                        },
                        indent=2,
                    )
                previous_session_removed = True

            response_status, response_payload = await request_bounded_response_json(
                client,
                "POST",
                f"{proxy_url}/ssh/configure",
                max_bytes=SSH_PROXY_CONFIGURE_RESPONSE_MAX_BYTES,
                params={"project_id": project_id},
                json_body={
                    "node_name": node_name,
                    "device": device_dict,
                    "persist": persist,
                    "force_recreate": force,  # v0.1.6: Allow forced recreation
                    "session_timeout": session_timeout,  # v0.27.0: Per-session timeout
                },
            )

            # Success - SSH connection established
            if response_status == 200:
                # Store proxy URL mapping for ssh_command routing (v0.26.0)
                response_data = response_payload
                if response_data is None:
                    return json.dumps(
                        with_rebind_context(
                            {
                                "error": "Invalid SSH proxy response",
                                "details": "The proxy returned an unreadable configuration response.",
                            },
                            previous_session_removed=previous_session_removed,
                            target_session_state="unknown",
                        ),
                        indent=2,
                    )
                if (
                    not isinstance(response_data, dict)
                    or response_data.get("node_name") != node_name
                    or response_data.get("project_id") != project_id
                    or response_data.get("connected") is not True
                ):
                    return json.dumps(
                        with_rebind_context(
                            {
                                "error": "Invalid SSH proxy response",
                                "details": "The proxy response did not confirm the requested project and node identity.",
                            },
                            previous_session_removed=previous_session_removed,
                            target_session_state="unknown",
                        ),
                        indent=2,
                    )
                session_id = response_data.get("session_id") if isinstance(response_data, dict) else None
                try:
                    if not isinstance(session_id, str) or str(UUID(session_id)) != session_id:
                        raise ValueError("Invalid session identifier")
                except (ValueError, AttributeError):
                    return json.dumps(
                        with_rebind_context(
                            {
                                "error": "Invalid SSH proxy response",
                                "details": "The proxy did not return a valid session identifier.",
                            },
                            previous_session_removed=previous_session_removed,
                            target_session_state="unknown",
                        ),
                        indent=2,
                    )
                app.ssh_proxy_mapping[mapping_key] = proxy_url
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

            session_conflict = _known_session_conflict_payload(response_status, response_payload)
            if session_conflict is not None:
                return json.dumps(
                    with_rebind_context(
                        session_conflict,
                        previous_session_removed=previous_session_removed,
                        target_session_state="unknown" if previous_session_removed else "not_contacted",
                    ),
                    indent=2,
                )

            # SSH connection error (400) or server error (500)
            if not isinstance(response_payload, dict):
                return json.dumps(
                    with_rebind_context(
                        {
                            "error": "SSH connection failed",
                            "details": "The proxy returned an unreadable configuration error.",
                        },
                        previous_session_removed=previous_session_removed,
                        target_session_state="unknown" if previous_session_removed else "not_connected",
                    ),
                    indent=2,
                )

            detail = response_payload.get("detail", {})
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
                with_rebind_context(
                    {
                        "error": "SSH connection failed",
                        "error_type": error_type if error_type in allowed_error_types else "unknown",
                        "details": "The proxy could not establish the requested guest session; raw diagnostics are omitted.",
                        "suggestion": "Check the device address, SSH service, and authorized credential source.",
                    },
                    previous_session_removed=previous_session_removed,
                    target_session_state="unknown" if previous_session_removed else "not_connected",
                ),
                indent=2,
            )

        except httpx.RequestError as e:
            # Network/connection errors
            return json.dumps(
                with_rebind_context(
                    {
                        "error": "Failed to connect to SSH proxy service",
                        "details": "The proxy request failed; raw transport diagnostics are omitted.",
                        "suggestion": "Ensure SSH proxy service is running: docker ps | grep gns3-ssh-proxy",
                    },
                    previous_session_removed=locals().get("previous_session_removed", False),
                    target_session_state=(
                        "unknown"
                        if locals().get("previous_session_removed", False)
                        else "not_connected"
                    ),
                ),
                indent=2,
            )

        except Exception as e:
            # Unexpected errors
            return json.dumps(
                with_rebind_context(
                    {
                        "error": "Unexpected error",
                        "details": f"SSH configuration failed ({type(e).__name__}); raw diagnostics are omitted.",
                        "suggestion": "Check SSH proxy logs for details",
                    },
                    previous_session_removed=locals().get("previous_session_removed", False),
                    target_session_state=(
                        "unknown"
                        if locals().get("previous_session_removed", False)
                        else "not_connected"
                    ),
                ),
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
    - Set read_timeout up to 900 seconds (the maximum accepted value)
    - Set wait_timeout=0 to return job_id immediately
    - Poll with: ssh_get_job_status(job_id)

    For interactive prompts:
    - Use expect_string with a conservative pattern: max 256 characters, at most one
      quantifier, and no groups, alternation, lookarounds, or backreferences. Netmiko's
      internal matcher has no per-match timeout; read_timeout is still bounded.
    - Example: expect_string=r"Delete filename.*?"

    Args:
        node_name: GNS3 node identifier
        command: Command to execute
        expect_string: Conservative regex subset (max 256 chars and one quantifier) to wait for; Netmiko has no per-match regex timeout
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        if owner_state == "not_found":
            return json.dumps(
                {
                    "connected": False,
                    "node_name": node_name,
                    "project_id": project_id,
                    "session_id": None,
                    "device_type": None,
                    "host": None,
                    "buffer_size": 0,
                    "total_commands": 0,
                    "created_at": None,
                    "persist": False,
                },
                indent=2,
            )
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    # Progress notification for long commands (v0.39.0)
    if ctx and wait_timeout > 10:
        await ctx.report_progress(
            progress=0,
            total=wait_timeout,
            message=f"Executing SSH command (timeout: {wait_timeout}s)...",
        )

    async with create_ssh_proxy_client(timeout=read_timeout + wait_timeout + 10) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "POST",
                f"{proxy_url}/ssh/send_command",
                max_bytes=SSH_PROXY_COMMAND_RESPONSE_MAX_BYTES,
                params={"project_id": project_id},
                json_body={
                    "node_name": node_name,
                    "command": command,
                    "expect_string": expect_string,
                    "read_timeout": read_timeout,
                    "wait_timeout": wait_timeout,
                    "strip_prompt": True,
                    "strip_command": True,
                },
            )

            if response_status == 200:
                result = response_payload
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                ):
                    return json.dumps({"error": "Invalid SSH command response"}, indent=2)
                # Progress notification for completion (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout, total=wait_timeout, message="SSH command completed"
                    )
                return json.dumps(result, indent=2)
            else:
                session_conflict = _known_session_conflict_payload(
                    response_status, response_payload
                )
                if session_conflict is not None:
                    return json.dumps(session_conflict, indent=2)
                # Progress notification for error (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout, total=wait_timeout, message="SSH command failed"
                    )
                if response_payload is None:
                    return json.dumps(
                        {
                            "error": "SSH command failed",
                            "details": "The proxy returned an unreadable or oversized command response.",
                        },
                        indent=2,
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    # Progress notification for long operations (v0.39.0)
    if ctx and wait_timeout > 10:
        await ctx.report_progress(
            progress=0,
            total=wait_timeout,
            message=f"Executing SSH config commands (timeout: {wait_timeout}s)...",
        )

    async with create_ssh_proxy_client(timeout=wait_timeout + 60) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "POST",
                f"{proxy_url}/ssh/send_config_set",
                max_bytes=SSH_PROXY_COMMAND_RESPONSE_MAX_BYTES,
                params={"project_id": project_id},
                json_body={
                    "node_name": node_name,
                    "config_commands": config_commands,
                    "wait_timeout": wait_timeout,
                    "exit_config_mode": True,
                },
            )

            if response_status == 200:
                result = response_payload
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                ):
                    return json.dumps({"error": "Invalid SSH configuration response"}, indent=2)
                # Progress notification for completion (v0.39.0)
                if ctx and wait_timeout > 10:
                    await ctx.report_progress(
                        progress=wait_timeout,
                        total=wait_timeout,
                        message="SSH config commands completed",
                    )
                return json.dumps(result, indent=2)
            else:
                session_conflict = _known_session_conflict_payload(
                    response_status, response_payload
                )
                if session_conflict is not None:
                    return json.dumps(session_conflict, indent=2)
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
        JSON with output, byte size, truncation status, and diff cursor handling status
    """
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    try:
        owner_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
        if owner_url is None:
            return json.dumps(
                {"error": "SSH session owner unavailable", "error_code": owner_state}, indent=2
            )
        proxy_url = owner_url if proxy is None else await _resolve_proxy_url(proxy)
        if proxy_url.rstrip("/") != owner_url.rstrip("/"):
            return json.dumps(
                {"error": "Proxy does not own the selected project session"}, indent=2
            )
    except Exception:
        return json.dumps(
            {
                "error": "Proxy resolution failed",
                "details": "The selected SSH proxy could not be resolved; inspect the approved proxy registry and connectivity.",
            },
            indent=2,
        )

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "POST",
                f"{proxy_url}/ssh/read_buffer",
                max_bytes=SSH_PROXY_BUFFER_RESPONSE_MAX_BYTES,
                params={"project_id": project_id},
                json_body={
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

            if response_status == 200:
                result = response_payload
                output = result.get("output") if isinstance(result, dict) else None
                if isinstance(output, str) and output.startswith("Error: Invalid regex pattern"):
                    return json.dumps(
                        {"error": "Invalid regex pattern", "details": output}, indent=2
                    )
                if (
                    not isinstance(result, dict)
                    or not isinstance(output, str)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                ):
                    return json.dumps(
                        {"error": "Invalid buffer response", "details": "Expected output text from SSH proxy."},
                        indent=2,
                    )
                return json.dumps(result, indent=2)

            detail = response_payload.get("detail") if isinstance(response_payload, dict) else None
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        if owner_state == "not_found":
            return json.dumps(
                {"status": "success", "message": f"No active SSH session for {node_name}"},
                indent=2,
            )
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            params = {"limit": limit}
            params["project_id"] = project_id
            if search:
                params["search"] = search

            response_status, response_payload = await request_bounded_response_json(
                client,
                "GET",
                f"{proxy_url}/ssh/history/{quote(node_name, safe='')}",
                max_bytes=SSH_PROXY_HISTORY_RESPONSE_MAX_BYTES,
                params=params,
            )

            if response_status == 200:
                result = response_payload
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                    or not isinstance(result.get("jobs"), list)
                ):
                    return json.dumps({"error": "Invalid SSH history response"}, indent=2)
                return json.dumps(result, indent=2)
            else:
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
    Get a job's scoped status and, explicitly, its full retained output.

    Use ssh_get_history() to find job_id, then get full output.

    Args:
        node_name: Node identifier
        job_id: Job ID from history

    Returns:
        JSON with status metadata, output, and error when available. Command text is not returned.

    Example:
        # 1. Get history
        history = ssh_get_history('R1', limit=10)

        # 2. Find job_id of interest

        # 3. Get full output
        ssh_get_command_output('R1', 'abc123-def456...')
    """
    # Get proxy URL for this node (v0.26.0)
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "GET",
                f"{proxy_url}/ssh/history/{quote(node_name, safe='')}/{job_id}",
                max_bytes=SSH_PROXY_JOB_STATUS_RESPONSE_MAX_BYTES,
                params={"include_output": True, "project_id": project_id},
            )

            if response_status == 200:
                job = response_payload
                if (
                    not isinstance(job, dict)
                    or job.get("job_id") != job_id
                    or job.get("node_name") != node_name
                    or job.get("project_id") != project_id
                ):
                    return json.dumps({"error": "Invalid job output response"}, indent=2)
                output = job.get("output")
                output_size_bytes = job.get("output_size_bytes")
                output_evicted = job.get("output_evicted")
                if (
                    not isinstance(output, str)
                    or not isinstance(output_size_bytes, int)
                    or isinstance(output_size_bytes, bool)
                    or output_size_bytes < 0
                    or not isinstance(output_evicted, bool)
                    or len(output.encode("utf-8", errors="replace")) != output_size_bytes
                    or (output_evicted and output_size_bytes != 0)
                ):
                    return json.dumps({"error": "Invalid job output response"}, indent=2)
                return json.dumps(job, indent=2)
            else:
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        if owner_state == "not_found":
            return json.dumps(
                {
                    "connected": False,
                    "node_name": node_name,
                    "project_id": project_id,
                    "session_id": None,
                    "device_type": None,
                    "host": None,
                    "buffer_size": 0,
                    "total_commands": 0,
                    "created_at": None,
                    "persist": False,
                },
                indent=2,
            )
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "GET",
                f"{proxy_url}/ssh/status/{quote(node_name, safe='')}",
                max_bytes=SSH_PROXY_SESSION_STATUS_RESPONSE_MAX_BYTES,
                params={"project_id": project_id},
            )

            if response_status == 200:
                result = response_payload
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                    or not isinstance(result.get("connected"), bool)
                ):
                    return json.dumps({"error": "Invalid SSH status response"}, indent=2)
                return json.dumps(result, indent=2)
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


@serialize_ssh_proxy_node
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        if owner_state == "not_found":
            return json.dumps(
                {
                    "status": "success",
                    "message": f"No active SSH session for {node_name}",
                },
                indent=2,
            )
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            removed, result_status = await disconnect_ssh_proxy_session(
                client,
                proxy_url,
                node_name,
                project_id=project_id,
            )
            if removed:
                mapping_key = ssh_mapping_key(project_id, node_name)
                if mapping_key is not None:
                    app.ssh_proxy_mapping.pop(mapping_key, None)
                return json.dumps(
                    {
                        "status": "success",
                        "message": (
                            f"Disconnected SSH session for {node_name}"
                            if result_status == "disconnected"
                            else f"No active SSH session for {node_name}"
                        ),
                    },
                    indent=2,
                )
            return json.dumps(
                {
                    "error": "SSH disconnect failed",
                    "error_code": result_status,
                    "details": (
                        "A command/configuration job is active; the session mapping was preserved."
                        if result_status == "SSH_SESSION_BUSY"
                        else "The proxy did not confirm removal; the session mapping was preserved."
                    ),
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
    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps(
            {"error": "Project scope required", "details": "Open or select a GNS3 project before cleaning SSH sessions."},
            indent=2,
        )

    if (
        not isinstance(clean_all, bool)
        or not isinstance(keep_nodes, list)
        or len(keep_nodes) > 128
        or any(not isinstance(node, str) or not node or len(node) > MAX_SSH_NODE_NAME_CHARS for node in keep_nodes)
    ):
        return json.dumps(
            {"error": "Invalid cleanup request", "details": "Cleanup requires up to 128 non-empty node names."},
            indent=2,
        )
    try:
        result = await cleanup_ssh_sessions_for_project(
            app,
            project_id,
            keep_nodes=keep_nodes,
            clean_all=clean_all,
        )
        return json.dumps({"project_id": project_id, **result}, indent=2)
    except Exception as e:
        return json.dumps(
            {
                "status": "incomplete",
                "project_id": project_id,
                "error": "SSH cleanup could not be completed",
                "error_type": type(e).__name__,
            },
            indent=2,
        )


# ============================================================================
# Job Status (for async polling)
# ============================================================================


async def ssh_get_job_status_impl(
    app: "IAppContext",
    node_name: str,
    job_id: str,
    include_output: bool = False,
    expected_project_id: str | None = None,
) -> str:
    """
    Check a node-scoped job through that node's configured proxy.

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

    project_id = _current_ssh_project_id(app)
    if expected_project_id is not None:
        try:
            if str(UUID(expected_project_id)) != expected_project_id:
                raise ValueError("project_id must use canonical lowercase UUID format")
        except (ValueError, TypeError, AttributeError):
            return json.dumps({"error": "Invalid project scope", "status": "unknown"}, indent=2)
        if project_id != expected_project_id:
            return json.dumps(
                {
                    "error": "Project scope changed while waiting",
                    "error_code": "project_scope_changed",
                    "status": "unknown",
                    "project_id": expected_project_id,
                    "job_id": job_id,
                    "node_name": node_name,
                },
                indent=2,
            )
    if project_id is None:
        return json.dumps({"error": "Project scope required", "details": "Open or select a GNS3 project before using SSH sessions."}, indent=2)
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        return json.dumps(
            {
                "error": "SSH session owner unavailable",
                "error_code": owner_state,
                "details": "The session is absent or its owner cannot be established from a complete authorized proxy inventory.",
            },
            indent=2,
        )
    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response_status, response_payload = await request_bounded_response_json(
                client,
                "GET",
                f"{proxy_url}/ssh/job/{quote(node_name, safe='')}/{job_id}",
                max_bytes=SSH_PROXY_JOB_STATUS_RESPONSE_MAX_BYTES,
                params={"include_output": include_output, "project_id": project_id},
            )

            if response_status == 200:
                job = response_payload
                if not isinstance(job, dict) or job.get("job_id") != job_id:
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                if job.get("node_name") != node_name:
                    return json.dumps(
                        {
                            "error": "Job not found for the requested node",
                            "error_code": "job_not_found",
                            "status": "not_found",
                            "project_id": project_id,
                            "job_id": job_id,
                            "node_name": node_name,
                        },
                        indent=2,
                    )
                if job.get("project_id") != project_id:
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                output = job.get("output")
                output_size_bytes = job.get("output_size_bytes")
                output_evicted = job.get("output_evicted")
                if (
                    not isinstance(output_size_bytes, int)
                    or isinstance(output_size_bytes, bool)
                    or output_size_bytes < 0
                    or not isinstance(output_evicted, bool)
                    or (output_evicted and output_size_bytes != 0)
                ):
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                if include_output and not isinstance(output, str):
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                if (
                    include_output
                    and len(output.encode("utf-8", errors="replace")) != output_size_bytes
                ):
                    return json.dumps({"error": "Invalid job status response"}, indent=2)
                result = {
                    "job_id": job_id,
                    "node_name": node_name,
                    "project_id": project_id,
                    "status": job.get("status"),
                    "started_at": job.get("started_at"),
                    "completed_at": job.get("completed_at"),
                    "execution_time": job.get("execution_time"),
                    "output_truncated": job.get("output_truncated") is True,
                    "output_evicted": output_evicted,
                    "output_size_bytes": output_size_bytes,
                }
                if include_output:
                    if isinstance(output, str):
                        result["output"] = output
                    if isinstance(job.get("error"), str) and job["error"]:
                        result["error"] = job["error"]
                return json.dumps(result, indent=2)

            detail = response_payload.get("detail") if isinstance(response_payload, dict) else None
            if isinstance(detail, dict):
                error = "Job status unavailable"
                details = "The proxy could not read the requested job; raw diagnostics are omitted."
            else:
                error = "Job status unavailable"
                details = "The proxy returned an unreadable job error; raw diagnostics are omitted."
            return json.dumps(
                {
                    "error": error,
                    "error_code": "job_not_found" if response_status == 404 else "proxy_error",
                    "status": "not_found" if response_status == 404 else "unknown",
                    "project_id": project_id,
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
                    "project_id": project_id,
                    "job_id": job_id,
                    "node_name": node_name,
                    "details": f"Proxy request failed ({type(e).__name__}); raw diagnostics are omitted.",
                },
                indent=2,
            )


async def ssh_wait_for_job_impl(
    app: "IAppContext", node_name: str, job_id: str, timeout_seconds: int = 30
) -> str:
    """Wait boundedly for a project/node-scoped SSH job to become terminal.

    The caller's project is pinned for the full wait. The proxy status route is
    read-only and output is always omitted, including when the job fails.
    """
    if (
        not isinstance(node_name, str)
        or not node_name
        or len(node_name) > MAX_SSH_NODE_NAME_CHARS
        or any(ord(char) < 32 or ord(char) == 127 for char in node_name)
    ):
        return json.dumps({"status": "read_error", "error": "Invalid node name"}, indent=2)
    if not isinstance(job_id, str) or len(job_id) != 36:
        return json.dumps({"status": "read_error", "error": "Invalid job ID"}, indent=2)
    try:
        if str(UUID(job_id)) != job_id:
            raise ValueError("job_id must use canonical lowercase UUID format")
    except (ValueError, TypeError, AttributeError):
        return json.dumps({"status": "read_error", "error": "Invalid job ID"}, indent=2)
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, int)
        or not 0 <= timeout_seconds <= 120
    ):
        return json.dumps({"status": "read_error", "error": "Invalid wait timeout"}, indent=2)

    project_id = _current_ssh_project_id(app)
    if project_id is None:
        return json.dumps(
            {
                "status": "read_error",
                "wait_status": "read_error",
                "error_code": "project_scope_required",
                "error": "A selected project is required to wait for an SSH job.",
                "job_id": job_id,
                "node_name": node_name,
            },
            indent=2,
        )

    latest: dict[str, Any] | None = None

    async def _read_job_state() -> StateObservation:
        nonlocal latest
        if _current_ssh_project_id(app) != project_id:
            latest = {
                "status": "unknown",
                "error_code": "project_scope_changed",
                "project_id": project_id,
                "node_name": node_name,
                "job_id": job_id,
            }
            raise WaitAbort("Project scope changed")
        raw_result = await ssh_get_job_status_impl(
            app,
            node_name,
            job_id,
            include_output=False,
            expected_project_id=project_id,
        )
        try:
            result = json.loads(raw_result)
        except (json.JSONDecodeError, TypeError):
            raise RuntimeError("Invalid job status response") from None
        if not isinstance(result, dict):
            raise RuntimeError("Invalid job status response")
        latest = result
        if result.get("error_code") == "project_scope_changed":
            raise WaitAbort("Project scope changed")
        if result.get("status") == "not_found" or result.get("error_code") == "job_not_found":
            return StateObservation(found=False, state=None)
        if result.get("error"):
            raise RuntimeError("Job status read failed")
        status = result.get("status")
        if status == "running":
            return StateObservation(found=True, state="running")
        if status in {"completed", "failed"}:
            return StateObservation(found=True, state="terminal")
        return StateObservation(found=True, state=None)

    wait_result = await wait_for_state(
        _read_job_state,
        "terminal",
        timeout_seconds,
        read_timeout_seconds=10.0,
    )
    latest = latest if isinstance(latest, dict) else {}
    job_status = latest.get("status")
    result: dict[str, Any] = {
        "status": job_status if wait_result.status == "reached" else wait_result.status,
        "wait_status": wait_result.status,
        "job_status": job_status,
        "project_id": project_id,
        "node_name": node_name,
        "job_id": job_id,
        "wait": wait_result.as_dict(),
    }
    for key in (
        "started_at",
        "completed_at",
        "execution_time",
        "output_size_bytes",
        "output_truncated",
        "output_evicted",
        "error_code",
    ):
        if key in latest:
            result[key] = latest[key]
    if wait_result.status == "not_found":
        result["error_code"] = "job_not_found"
    elif wait_result.status == "read_error" and result.get("error_code") is None:
        result["error_code"] = "job_status_read_error"
    if wait_result.status == "read_error":
        result["read_error_type"] = wait_result.read_error_type
    return json.dumps(result, indent=2)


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
                "type": "configure" | "command" | "read" | "job_status" | "job_wait" | "disconnect",
                "node_name": "NodeName",
                ...other parameters specific to operation type
            }

            Operation types and parameters:

            - "configure": node_name, device_dict; optional deprecated persist, force, proxy,
              and session_timeout (default 14400 seconds).
            - "command": node_name and command (string for one command, list of
              strings for configuration mode); optional expect_string, read_timeout,
              and wait_timeout. expect_string is restricted to a conservative subset;
              the full batch has a 300-second deadline and 512 KiB aggregate output cap.
              Commands may change guest state.
            - "read": node_name plus optional mode/pages/pattern/case_insensitive/
              invert/before/after/context. Proxy defaults to the node mapping; an
              explicit proxy value overrides it.
            - "job_status": node_name and job_id; include_output is false by default.
              `output_truncated` and `output_evicted` remain available without output content;
              an evicted job keeps status/metadata but no longer has retained output text.
              Running jobs are reported as pending and stop the batch.
            - "job_wait": node_name, job_id, and optional wait_timeout (0-120 seconds).
              Polls the project/node-scoped status route until completed/failed or timeout;
              output is always omitted and the wait duration counts toward the batch budget.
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
    valid_types = {"configure", "command", "read", "job_status", "job_wait", "disconnect"}
    operations = operations if operations_is_list else []
    batch_wait_budget_seconds = 0

    def _target(op: Any) -> dict[str, Any]:
        node_name = op.get("node_name") if isinstance(op, dict) else None
        if (
            isinstance(node_name, str)
            and 0 < len(node_name) <= MAX_SSH_NODE_NAME_CHARS
            and not any(ord(char) < 32 or ord(char) == 127 for char in node_name)
        ):
            return {"node_name": node_name}
        return {}

    def _invalid_batch(index: int | None, message: str) -> str:
        results = [
            {
                "operation_index": item_index,
                "operation_type": (
                    op.get("type")
                    if isinstance(op, dict)
                    and isinstance(op.get("type"), str)
                    and len(op.get("type")) <= 16
                    and op.get("type") in valid_types
                    else None
                ),
                "node_name": _target(op).get("node_name"),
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
        try:
            number = float(value)
        except OverflowError:
            return False
        return math.isfinite(number) and (number >= 0 if allow_zero else number > 0)

    def _optional_field_is(value: Any, expected_type: type) -> bool:
        return value is None or isinstance(value, expected_type)

    if not operations_is_list:
        return _invalid_batch(None, "operations must be a list.")
    if len(operations) > MAX_SSH_BATCH_OPERATIONS:
        count = len(operations)
        return json.dumps(
            {
                "status": "invalid_request",
                "validation_error": {"operation_index": None, "message": "Batch exceeds the 32 operation limit."},
                "completed": [],
                "failed": [],
                "pending": [],
                "uncertain": [],
                "not_attempted": [],
                "skipped": [],
                "not_attempted_count": count,
                "results": [],
                "total_operations": count,
                "execution_time": round(time.time() - start_time, 2),
                "warnings": ["No operation was attempted because the batch exceeded its size limit."],
            },
            indent=2,
        )

    batch_text_bytes = 0

    def _add_text_bytes(value: str) -> bool:
        nonlocal batch_text_bytes
        if len(value) > MAX_SSH_BATCH_TEXT_BYTES - batch_text_bytes:
            return False
        batch_text_bytes += len(value.encode("utf-8", errors="replace"))
        return batch_text_bytes <= MAX_SSH_BATCH_TEXT_BYTES

    def _valid_text(value: Any, max_bytes: int, allow_empty: bool = False) -> bool:
        if not isinstance(value, str) or (not allow_empty and not value):
            return False
        if len(value) > max_bytes:
            return False
        if len(value.encode("utf-8", errors="replace")) > max_bytes:
            return False
        return not any(char in value for char in ("\x00", "\r", "\n"))

    for idx, op in enumerate(operations):
        if not isinstance(op, dict):
            return _invalid_batch(idx, f"Operation {idx} must be an object.")
        if len(op) > 16:
            return _invalid_batch(idx, f"Operation {idx} contains unsupported fields.")
        for key in op:
            if not isinstance(key, str) or len(key) > 32 or not _add_text_bytes(key):
                return _invalid_batch(idx, f"Operation {idx} contains an invalid or oversized field name.")
        op_type = op.get("type")
        if not isinstance(op_type, str) or len(op_type) > 16 or op_type not in valid_types:
            return _invalid_batch(idx, f"Operation {idx} has an unsupported type.")
        node_name = op.get("node_name")
        if (
            not _valid_text(node_name, MAX_SSH_NODE_NAME_CHARS * 4)
            or len(node_name) > MAX_SSH_NODE_NAME_CHARS
            or any(ord(char) < 32 or ord(char) == 127 for char in node_name)
        ):
            return _invalid_batch(idx, f"Operation {idx} node_name is invalid or exceeds 128 characters.")
        if node_name == "@":
            return _invalid_batch(
                idx,
                "The '@' proxy command target is retired. "
                "Use proxy_ping for bounded ICMP diagnostics.",
            )
        allowed_fields = {
            "configure": {
                "type",
                "node_name",
                "device_dict",
                "password_secret_ref",
                "enable_secret_ref",
                "persist",
                "force",
                "proxy",
                "session_timeout",
            },
            "command": {"type", "node_name", "command", "expect_string", "read_timeout", "wait_timeout"},
            "read": {"type", "node_name", "mode", "pages", "pattern", "case_insensitive", "invert", "before", "after", "context", "proxy"},
            "job_status": {"type", "node_name", "job_id", "include_output"},
            "job_wait": {"type", "node_name", "job_id", "wait_timeout"},
            "disconnect": {"type", "node_name"},
        }[op_type]
        if len(op) > len(allowed_fields) or set(op) - allowed_fields:
            return _invalid_batch(idx, f"Operation {idx} contains unsupported fields.")
        if not _add_text_bytes(node_name) or not _add_text_bytes(op_type):
            return _invalid_batch(idx, "Batch exceeds the 256 KiB text limit.")
        if op.get("proxy") is not None:
            if not _valid_text(op["proxy"], 128) or not _add_text_bytes(op["proxy"]):
                return _invalid_batch(idx, f"Operation {idx} proxy is invalid or oversized.")
        if op_type == "configure":
            device_dict = op.get("device_dict")
            if not isinstance(device_dict, dict):
                return _invalid_batch(idx, f"Configure operation {idx} requires device_dict as an object.")
            device_fields = {"device_type", "host", "username", "port"}
            for key in device_dict:
                if not isinstance(key, str) or len(key) > 32 or not _add_text_bytes(key):
                    return _invalid_batch(idx, f"Configure operation {idx} contains an invalid or oversized device field name.")
            if len(device_dict) > len(device_fields) or set(device_dict) - device_fields:
                return _invalid_batch(idx, f"Configure operation {idx} contains unsupported device fields.")
            required_device_fields = (("device_type", 64), ("host", 1012), ("username", 512))
            if any(not _valid_text(device_dict.get(key), limit) for key, limit in required_device_fields):
                return _invalid_batch(idx, f"Configure operation {idx} contains an invalid or oversized device field.")
            if len(device_dict["device_type"]) > 64 or len(device_dict["host"]) > 253 or len(device_dict["username"]) > 128:
                return _invalid_batch(idx, f"Configure operation {idx} contains an oversized device field.")
            if any(not (char.isascii() and (char.isalnum() or char in "_.-")) for char in device_dict["device_type"]):
                return _invalid_batch(idx, f"Configure operation {idx} has an invalid device_type.")
            if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in device_dict["host"]):
                return _invalid_batch(idx, f"Configure operation {idx} has an invalid host.")
            password_secret_ref = op.get("password_secret_ref")
            if (
                not _valid_text(password_secret_ref, 64)
                or not is_valid_guest_secret_ref(password_secret_ref)
                or not _add_text_bytes(password_secret_ref)
            ):
                return _invalid_batch(
                    idx,
                    f"Configure operation {idx} requires a valid password_secret_ref; raw credentials are not accepted.",
                )
            enable_secret_ref = op.get("enable_secret_ref")
            if enable_secret_ref is not None and (
                not _valid_text(enable_secret_ref, 64)
                or not is_valid_guest_secret_ref(enable_secret_ref)
                or not _add_text_bytes(enable_secret_ref)
            ):
                return _invalid_batch(idx, f"Configure operation {idx} enable_secret_ref is invalid.")
            port = device_dict.get("port", 22)
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                return _invalid_batch(idx, f"Configure operation {idx} port must be from 1 to 65535.")
            for value in device_dict.values():
                if isinstance(value, str) and not _add_text_bytes(value):
                    return _invalid_batch(idx, "Batch exceeds the 256 KiB text limit.")
            if not isinstance(op.get("persist", True), bool) or not isinstance(op.get("force", False), bool):
                return _invalid_batch(idx, f"Configure operation {idx} persist and force must be booleans.")
            if not isinstance(op.get("proxy", "host"), str) or not op.get("proxy", "host"):
                return _invalid_batch(idx, f"Configure operation {idx} proxy must be a non-empty string.")
            if not _is_int(op.get("session_timeout", 14400), minimum=60) or op.get("session_timeout", 14400) > 86400:
                return _invalid_batch(idx, f"Configure operation {idx} session_timeout must be from 60 to 86400 seconds.")
        if op_type == "command":
            command = op.get("command")
            if isinstance(command, list):
                if not command or len(command) > MAX_SSH_CONFIG_COMMANDS:
                    return _invalid_batch(idx, f"Command operation {idx} configuration must contain 1 to 128 lines.")
                if any(not isinstance(item, str) for item in command):
                    return _invalid_batch(idx, f"Command operation {idx} configuration lines must be strings.")
                config_bytes = 0
                for line in command:
                    if not _valid_text(line, MAX_SSH_CONFIG_LINE_BYTES):
                        return _invalid_batch(idx, f"Command operation {idx} contains an invalid or oversized configuration line.")
                    config_bytes += len(line.encode("utf-8", errors="replace"))
                    if not _add_text_bytes(line):
                        return _invalid_batch(idx, "Batch exceeds the 256 KiB text limit.")
                if config_bytes > MAX_SSH_CONFIG_TOTAL_BYTES:
                    return _invalid_batch(idx, f"Command operation {idx} exceeds the 64 KiB configuration limit.")
            elif isinstance(command, str):
                if not _valid_text(command, MAX_SSH_COMMAND_BYTES) or not _add_text_bytes(command):
                    return _invalid_batch(idx, f"Command operation {idx} is invalid, oversized, or exceeds the batch text limit.")
            else:
                return _invalid_batch(idx, f"Command operation {idx} requires a command string or configuration list.")
            if not _optional_field_is(op.get("expect_string"), str):
                return _invalid_batch(idx, f"Command operation {idx} expect_string must be a string when supplied.")
            if op.get("expect_string") is not None and (
                not _is_safe_netmiko_expect_pattern(op["expect_string"])
                or not _add_text_bytes(op["expect_string"])
            ):
                return _invalid_batch(idx, f"Command operation {idx} expect_string is invalid or oversized.")
            if not _is_timeout(op.get("read_timeout", 30.0), allow_zero=False):
                return _invalid_batch(idx, f"Command operation {idx} read_timeout must be a finite positive number.")
            if float(op.get("read_timeout", 30.0)) < 0.1 or float(op.get("read_timeout", 30.0)) > 900:
                return _invalid_batch(idx, f"Command operation {idx} read_timeout must be from 0.1 to 900 seconds.")
            if not _is_int(op.get("wait_timeout", 30)):
                return _invalid_batch(idx, f"Command operation {idx} wait_timeout must be a non-negative integer.")
            if op.get("wait_timeout", 30) > 120:
                return _invalid_batch(idx, f"Command operation {idx} wait_timeout must not exceed 120 seconds.")
            batch_wait_budget_seconds += op.get("wait_timeout", 30)
            if batch_wait_budget_seconds > MAX_SSH_BATCH_DURATION_SECONDS:
                return _invalid_batch(
                    idx,
                    "The aggregate command/job wait_timeout values exceed the 300-second batch budget.",
                )
        if op_type == "read":
            mode = op.get("mode", "diff")
            if (
                not isinstance(mode, str)
                or len(mode) > 16
                or mode not in {"diff", "last_page", "num_pages", "all"}
                or not _add_text_bytes(mode)
            ):
                return _invalid_batch(idx, f"Read operation {idx} mode must be diff, last_page, num_pages, or all.")
            if not _is_int(op.get("pages", 1), minimum=1) or op.get("pages", 1) > 100:
                return _invalid_batch(idx, f"Read operation {idx} pages must be from 1 to 100.")
            if not _optional_field_is(op.get("pattern"), str):
                return _invalid_batch(idx, f"Read operation {idx} pattern must be a string when supplied.")
            if op.get("pattern") is not None and (
                len(op["pattern"]) > MAX_SSH_PATTERN_CHARS
                or any(char in op["pattern"] for char in ("\x00", "\r", "\n"))
                or not _add_text_bytes(op["pattern"])
            ):
                return _invalid_batch(idx, f"Read operation {idx} pattern is invalid or oversized.")
            if op.get("pattern"):
                try:
                    re.compile(op["pattern"])
                except re.error:
                    return _invalid_batch(idx, f"Read operation {idx} pattern is invalid or unsupported.")
            if any(not isinstance(op.get(key, False), bool) for key in ("case_insensitive", "invert")):
                return _invalid_batch(idx, f"Read operation {idx} case_insensitive and invert must be booleans.")
            if any(not _is_int(op.get(key, 0)) for key in ("before", "after", "context")):
                return _invalid_batch(idx, f"Read operation {idx} context line counts must be non-negative integers.")
            if any(op.get(key, 0) > 100 for key in ("before", "after", "context")):
                return _invalid_batch(idx, f"Read operation {idx} context line counts must not exceed 100.")
            if op.get("proxy") is not None and (not isinstance(op["proxy"], str) or not op["proxy"]):
                return _invalid_batch(idx, f"Read operation {idx} proxy must be a non-empty string when supplied.")
        if op_type in {"job_status", "job_wait"}:
            if (
                not isinstance(op.get("job_id"), str)
                or len(op["job_id"]) != 36
                or not _add_text_bytes(op["job_id"])
            ):
                return _invalid_batch(idx, f"Job status operation {idx} requires a UUID job_id.")
            try:
                if str(UUID(op["job_id"])) != op["job_id"]:
                    raise ValueError("job_id must use canonical lowercase UUID format")
            except (ValueError, AttributeError):
                return _invalid_batch(idx, f"Job status operation {idx} job_id must be a canonical UUID.")
            if op_type == "job_status" and not isinstance(op.get("include_output", False), bool):
                return _invalid_batch(idx, f"Job status operation {idx} include_output must be a boolean.")
            if op_type == "job_wait":
                wait_timeout = op.get("wait_timeout", 30)
                if not _is_int(wait_timeout) or wait_timeout > 120:
                    return _invalid_batch(idx, f"Job wait operation {idx} wait_timeout must be an integer from 0 to 120 seconds.")
                batch_wait_budget_seconds += wait_timeout
                if batch_wait_budget_seconds > MAX_SSH_BATCH_DURATION_SECONDS:
                    return _invalid_batch(
                        idx,
                        "The aggregate command/job wait_timeout values exceed the 300-second batch budget.",
                    )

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

    # Validate every configure transport before resolving secrets or dispatching
    # earlier operations in the same ordered batch. The helper repeats this
    # check immediately before any per-node teardown/rebind.
    for idx, op in enumerate(operations):
        if op["type"] != "configure":
            continue
        if op.get("proxy", "host") != "host" and not _guest_secret_transport_is_protected(
            SSH_PROXY_URL
        ):
            return _invalid_batch(
                idx,
                "The proxy registry endpoint does not provide protected transport; no SSH operation was attempted.",
            )
        try:
            proxy_url = await _resolve_proxy_url(op.get("proxy", "host"))
        except Exception:
            return _invalid_batch(
                idx,
                "The configure proxy could not be resolved; no SSH operation was attempted.",
            )
        if not _guest_secret_transport_is_protected(proxy_url):
            return _invalid_batch(
                idx,
                "The configure proxy does not provide protected guest-secret transport; no SSH operation was attempted.",
            )

    # Resolve every configured reference before the first proxy request so a
    # missing/invalid secret cannot fail halfway through an ordered batch.
    resolved_guest_credentials: dict[int, dict[str, str]] = {}
    for idx, op in enumerate(operations):
        if op["type"] != "configure":
            continue
        try:
            credentials = {
                "password": resolve_guest_secret(op["password_secret_ref"]),
            }
            enable_secret_ref = op.get("enable_secret_ref")
            if enable_secret_ref is not None:
                credentials["secret"] = resolve_guest_secret(enable_secret_ref)
        except GuestSecretProviderError:
            resolved_guest_credentials.clear()
            return _invalid_batch(
                idx,
                "A server-side guest secret reference could not be resolved; no SSH operation was attempted.",
            )
        except Exception:
            resolved_guest_credentials.clear()
            return _invalid_batch(
                idx,
                "The server-side guest secret provider failed; no SSH operation was attempted.",
            )
        resolved_guest_credentials[idx] = credentials

    outcomes: list[dict[str, Any]] = []
    batch_output_bytes = 0
    batch_deadline = time.monotonic() + MAX_SSH_BATCH_DURATION_SECONDS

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
        if op_type == "job_wait":
            if result_data.get("wait_status") == "not_found":
                return "failed"
            if result_data.get("wait_status") == "read_error":
                return "uncertain"
            if result_data.get("wait_status") == "unknown":
                return "uncertain"
            if result_data.get("wait_status") == "timed_out":
                return "pending"
            if result_data.get("wait_status") == "reached":
                if result_data.get("job_status") == "completed":
                    return "completed"
                if result_data.get("job_status") == "failed":
                    return "failed"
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

    async def _dispatch(op: dict[str, Any], operation_index: int) -> Any:
        op_type = op["type"]
        node_name = op["node_name"]
        if op_type == "configure":
            device_dict = dict(op["device_dict"])
            device_dict.update(resolved_guest_credentials.pop(operation_index))
            return await configure_ssh_impl(
                app,
                node_name,
                device_dict,
                op.get("persist", True),
                op.get("force", False),
                op.get("proxy", "host"),
                op.get("session_timeout", 14400),
            )
        if op_type == "command":
            command = op["command"]
            if isinstance(command, list):
                return await ssh_send_config_set_impl(
                    app,
                    node_name,
                    command,
                    op.get("wait_timeout", 30),
                )
            return await ssh_send_command_impl(
                app,
                node_name,
                command,
                op.get("expect_string"),
                op.get("read_timeout", 30.0),
                op.get("wait_timeout", 30),
            )
        if op_type == "read":
            return await ssh_read_buffer_impl(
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
        if op_type == "job_status":
            return await ssh_get_job_status_impl(
                app,
                node_name,
                op["job_id"],
                include_output=op.get("include_output", False),
            )
        if op_type == "job_wait":
            return await ssh_wait_for_job_impl(
                app,
                node_name,
                op["job_id"],
                timeout_seconds=op.get("wait_timeout", 30),
            )
        return await ssh_disconnect_impl(app, node_name)

    for idx, op in enumerate(operations):
        op_type = op["type"]
        node_name = op["node_name"]
        remaining_seconds = batch_deadline - time.monotonic()
        if remaining_seconds <= 0:
            outcomes.extend(
                {
                    "operation_index": later_index,
                    "operation_type": later_op["type"],
                    "node_name": later_op["node_name"],
                    "target": _target(later_op),
                    "success": False,
                    "status": "not_attempted",
                    "skipped": True,
                    "reason": "The hard 300-second batch deadline expired before this operation was started.",
                }
                for later_index, later_op in enumerate(operations[idx:], start=idx)
            )
            break
        try:
            result = await asyncio.wait_for(_dispatch(op, idx), timeout=remaining_seconds)

            result_data = _decode_result(result)
            batch_output_bytes += _bound_batch_output(
                result_data,
                MAX_SSH_BATCH_OUTPUT_BYTES - batch_output_bytes,
            )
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
            if op_type in {"job_status", "job_wait"} and isinstance(result_data, dict):
                outcome["job_status"] = result_data.get("job_status", result_data.get("status"))
                if op_type == "job_wait":
                    outcome["wait_status"] = result_data.get("wait_status")
                if result_data.get("error_code"):
                    outcome["error_code"] = result_data["error_code"]
            if status == "failed":
                failure_message = result_data.get("error")
                if not failure_message and op_type == "job_status" and result_data.get("status") == "failed":
                    failure_message = "SSH job reached terminal failed status."
                elif not failure_message and op_type == "job_wait" and result_data.get("job_status") == "failed":
                    failure_message = "SSH job reached terminal failed status."
                elif not failure_message and op_type == "job_wait" and result_data.get("wait_status") == "not_found":
                    failure_message = "SSH job was not found in the requested project/node scope."
                if failure_message:
                    outcome["error"] = failure_message
                if result_data.get("details") is not None:
                    outcome["details"] = result_data["details"]
                outcome["result"] = result_data
            elif status in {"completed", "pending"}:
                outcome["result"] = result_data
            else:
                outcome["error"] = "SSH helper returned a response that could not be classified."
                outcome["result"] = result_data if result_data is not None else result
            outcomes.append(outcome)
        except asyncio.TimeoutError:
            outcomes.append(
                {
                    "operation_index": idx,
                    "operation_type": op_type,
                    "node_name": node_name,
                    "target": _target(op),
                    "success": False,
                    "status": "uncertain",
                    "error_type": "BatchDeadlineExceeded",
                    "error": "The hard 300-second batch deadline expired while the operation was in progress; its outcome may be unknown.",
                }
            )
            status = "uncertain"
        except Exception:
            outcomes.append(
                {
                    "operation_index": idx,
                    "operation_type": op_type,
                    "node_name": node_name,
                    "target": _target(op),
                    "success": False,
                    "status": "uncertain",
                    "error_type": "UnexpectedError",
                    "error": "SSH helper failed unexpectedly; inspect the proxy through an approved diagnostic path.",
                }
            )
            status = "uncertain"

        if outcomes[-1]["status"] in {"failed", "pending", "uncertain"}:
            stop_reason = (
                "A command is still running; later commands were not sent to avoid overlapping work."
                if outcomes[-1]["status"] == "pending"
                else "A preceding operation failed or has an uncertain outcome."
            )
            if outcomes[-1].get("error_type") == "BatchDeadlineExceeded":
                stop_reason = "The operation exceeded the batch deadline; its outcome is uncertain and later operations were not sent."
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

    resolved_guest_credentials.clear()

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
                "The SSH batch has a hard 300-second wall-clock deadline; a call interrupted after dispatch has an uncertain outcome.",
            ],
        },
        indent=2,
    )
