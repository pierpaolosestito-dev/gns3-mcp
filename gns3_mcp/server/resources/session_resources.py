"""
Session-related MCP Resources

Handles resources for console and SSH sessions, including history and buffers.
"""

import json
import os
from typing import TYPE_CHECKING, Any, Dict, List
from urllib.parse import quote
from uuid import UUID

import httpx
from error_utils import create_error_response
from models import ErrorCode
from tabulate import tabulate
from ssh_proxy_client import create_ssh_proxy_client
from ssh_proxy_state import (
    fetch_authorized_proxy_targets,
    fetch_authorized_proxy_session_inventories,
    recover_ssh_proxy_mapping,
)

if TYPE_CHECKING:
    from interfaces import IAppContext


# SSH Proxy API URL (same as ssh_tools.py)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")


def format_table(data: List[Dict[str, Any]], columns: List[str]) -> str:
    """Format list of dicts as simple text table

    Args:
        data: List of dictionaries containing data
        columns: List of column names to include in output

    Returns:
        Formatted table string with "simple" style (no borders)
    """
    if not data:
        return "No items found"

    # Extract specified columns from each dict
    rows = [[item.get(col, "") for col in columns] for item in data]
    return tabulate(rows, headers=columns, tablefmt="simple")


def _is_canonical_project_id(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


async def list_console_sessions_impl(app: "IAppContext", project_id: str | None = None) -> str:
    """
    List all active console sessions (optionally filtered by project)

    Resource URIs:
    - projects://{project_id}/sessions/console/ (filtered by project)
    - sessions://console/?project_id={id} (filtered by project)
    - sessions://console/ (all sessions)

    Args:
        project_id: Optional project ID to filter sessions by. If None, returns all sessions.

    Returns:
        Formatted text table of console session information for project nodes (or all if no filter)
    """
    try:
        # If project_id provided, get nodes in the project to filter sessions
        if project_id:
            nodes_data = await app.gns3.get_nodes(project_id)
            project_node_names = {node["name"] for node in nodes_data}
        else:
            project_node_names = None  # No filtering

        # Build sessions list (filtered or all); list_sessions() is keyed by session_id
        sessions = [
            info
            for info in app.console.list_sessions().values()
            if project_node_names is None or info["node_name"] in project_node_names
        ]

        return format_table(
            sessions,
            columns=[
                "node_name",
                "connected",
                "host",
                "port",
                "buffer_size",
                "reconnects",
                "created_at",
            ],
        )
    except Exception as e:
        return f"Error: Failed to list console sessions\nDetails: {str(e)}"


async def get_console_session_impl(app: "IAppContext", node_name: str) -> str:
    """
    Get console session status for a specific node

    Resource URI: gns3://sessions/console/{node_name}

    Args:
        node_name: Name of the node

    Returns:
        JSON object with console session status
    """
    try:
        session_id = app.console.get_session_id(node_name)
        session_info = app.console.list_sessions().get(session_id) if session_id else None

        if not session_info:
            return json.dumps(
                {
                    "connected": False,
                    "node_name": node_name,
                    "session_id": None,
                    "host": None,
                    "port": None,
                    "buffer_size": 0,
                    "created_at": None,
                },
                indent=2,
            )

        return json.dumps({"session_id": session_id, **session_info}, indent=2)
    except Exception as e:
        return json.dumps(
            {"error": "Failed to get console session", "node_name": node_name, "details": str(e)},
            indent=2,
        )


async def list_ssh_sessions_impl(app: "IAppContext", project_id: str | None = None) -> str:
    """
    List all active SSH sessions (optionally filtered by project) (Multi-Proxy Aggregation v0.26.0)

    Queries all proxies (host + discovered lab proxies) and aggregates sessions.

    Resource URIs:
    - projects://{project_id}/sessions/ssh/ (filtered by project)
    - sessions://ssh/?project_id={id} (filtered by project)
    - sessions://ssh/ (all sessions)

    Args:
        project_id: Optional project ID to filter sessions by. If None, returns all sessions.

    Returns:
        Formatted text table of SSH session information with proxy details for each session
    """
    if project_id is not None and not _is_canonical_project_id(project_id):
        return json.dumps(
            {
                "status": "invalid_scope",
                "project_id": None,
                "error": "The project filter must be a canonical UUID.",
            },
            indent=2,
        )

    inventories, status = await fetch_authorized_proxy_session_inventories()
    if inventories is None:
        return json.dumps(
            {
                "status": "incomplete",
                "project_id": project_id,
                "error_code": status,
                "error": "The complete authorized proxy session inventory could not be read.",
            },
            indent=2,
        )

    sessions = []
    for proxy_info, proxy_sessions in inventories:
        for session in proxy_sessions:
            if project_id is not None and session.get("project_id") != project_id:
                continue
            session_with_proxy = dict(session)
            session_with_proxy["proxy_id"] = proxy_info["proxy_id"]
            session_with_proxy["proxy_hostname"] = proxy_info["hostname"]
            session_with_proxy["proxy_type"] = proxy_info["type"]
            sessions.append(session_with_proxy)

    return json.dumps(
        {"status": "complete", "project_id": project_id, "sessions": sessions},
        indent=2,
    )


async def get_ssh_session_impl(app: "IAppContext", node_name: str) -> str:
    """
    Get SSH session status for a specific node (Multi-Proxy Aware v0.26.0)

    Routes to the correct proxy based on stored proxy mapping.

    Resource URI: gns3://sessions/ssh/{node_name}

    Args:
        node_name: Name of the node

    Returns:
        JSON object with SSH session status and proxy info
    """
    project_id = getattr(app, "current_project_id", None)
    if not isinstance(project_id, str) or not project_id:
        return json.dumps({"error": "Select a project before reading a node SSH session"})
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        if owner_state == "not_found":
            return json.dumps({"connected": False, "project_id": project_id, "node_name": node_name})
        return json.dumps({"error": "SSH session owner unresolved", "error_code": owner_state})

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response = await client.get(
                f"{proxy_url}/ssh/status/{quote(node_name, safe='')}",
                params={"project_id": project_id},
            )

            if response.status_code == 200:
                result = response.json()
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                    or not isinstance(result.get("connected"), bool)
                ):
                    return json.dumps({"error": "Invalid SSH status response"})
                # Add proxy info to response
                result["proxy_url"] = proxy_url
                return json.dumps(result, indent=2)
            else:
                # Should not happen, but handle gracefully
                return json.dumps(
                    {
                        "connected": False,
                        "node_name": node_name,
                        "error": "Status check failed",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Failed to get SSH session status",
                    "node_name": node_name,
                    "details": "The authorized SSH proxy request failed; raw diagnostics are omitted.",
                },
                indent=2,
            )


async def get_ssh_history_impl(
    app: "IAppContext", node_name: str, limit: int = 50, search: str | None = None
) -> str:
    """
    Get SSH command history for a specific node (Multi-Proxy Aware v0.26.0)

    Routes to the correct proxy based on stored proxy mapping.

    Resource URI: gns3://sessions/ssh/{node_name}/history

    Args:
        node_name: Name of the node
        limit: Maximum number of commands to return (default: 50)
        search: Optional search filter for command text

    Returns:
        JSON object with command history and proxy info
    """
    project_id = getattr(app, "current_project_id", None)
    if not isinstance(project_id, str) or not project_id:
        return json.dumps({"error": "Select a project before reading SSH history"})
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        return json.dumps({"error": "SSH session owner unresolved", "error_code": owner_state})

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            params = {"limit": limit}
            params["project_id"] = project_id
            if search:
                params["search"] = search

            response = await client.get(
                f"{proxy_url}/ssh/history/{quote(node_name, safe='')}", params=params
            )

            if response.status_code == 200:
                result = response.json()
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                    or not isinstance(result.get("jobs"), list)
                ):
                    return json.dumps({"error": "Invalid SSH history response"})
                result["proxy_url"] = proxy_url
                return json.dumps(result, indent=2)
            else:
                return json.dumps(
                    {
                        "error": "History retrieval failed",
                        "details": "The authorized SSH proxy could not read the requested history.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Failed to get SSH command history",
                    "node_name": node_name,
                    "details": "The authorized SSH proxy request failed; raw diagnostics are omitted.",
                },
                indent=2,
            )


async def get_ssh_buffer_impl(
    app: "IAppContext", node_name: str, mode: str = "diff", pages: int = 1
) -> str:
    """
    Get SSH continuous buffer for a specific node (Multi-Proxy Aware v0.26.0)

    Routes to the correct proxy based on stored proxy mapping.

    Resource URI: gns3://sessions/ssh/{node_name}/buffer

    Args:
        node_name: Name of the node
        mode: Output mode (diff/last_page/num_pages/all)
        pages: Number of pages for num_pages mode

    Returns:
        JSON object with buffer output and proxy info
    """
    project_id = getattr(app, "current_project_id", None)
    if not isinstance(project_id, str) or not project_id:
        return json.dumps({"error": "Select a project before reading an SSH buffer"})
    proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
    if proxy_url is None:
        return json.dumps({"error": "SSH session owner unresolved", "error_code": owner_state})

    async with create_ssh_proxy_client(timeout=30.0) as client:
        try:
            response = await client.post(
                f"{proxy_url}/ssh/read_buffer",
                params={"project_id": project_id},
                json={"node_name": node_name, "mode": mode, "pages": pages},
            )

            if response.status_code == 200:
                result = response.json()
                if (
                    not isinstance(result, dict)
                    or result.get("node_name") != node_name
                    or result.get("project_id") != project_id
                ):
                    return json.dumps({"error": "Invalid SSH buffer response"})
                result["proxy_url"] = proxy_url
                return json.dumps(result, indent=2)
            else:
                return json.dumps(
                    {
                        "error": "Buffer read failed",
                        "details": "The authorized SSH proxy could not read the requested buffer.",
                    },
                    indent=2,
                )

        except Exception as e:
            return json.dumps(
                {
                    "error": "Failed to read SSH buffer",
                    "node_name": node_name,
                    "details": "The authorized SSH proxy request failed; raw diagnostics are omitted.",
                },
                indent=2,
            )


async def get_proxy_status_impl(app: "IAppContext") -> str:
    """
    Get SSH proxy service status

    Resource URI: gns3://proxy/status

    Returns:
        JSON object with proxy service status
    """
    async with httpx.AsyncClient(timeout=10.0, follow_redirects=False, trust_env=False) as client:
        try:
            response = await client.get(f"{SSH_PROXY_URL}/health")

            if response.status_code == 200:
                data = response.json()
                return json.dumps(
                    {
                        "status": "running",
                        "url": SSH_PROXY_URL,
                        "version": data.get("version", "unknown"),
                        "health": "healthy",
                    },
                    indent=2,
                )
            else:
                return json.dumps(
                    {
                        "status": "unhealthy",
                        "url": SSH_PROXY_URL,
                        "error": "Non-200 response from health check",
                    },
                    indent=2,
                )

        except Exception:
            return json.dumps(
                {
                    "status": "unreachable",
                    "url": SSH_PROXY_URL,
                    "error": "The authorized SSH proxy health endpoint could not be read.",
                    "suggestion": "Ensure SSH proxy service is running: docker ps | grep gns3-ssh-proxy",
                },
                indent=2,
            )


async def get_proxy_registry_impl(app: "IAppContext") -> str:
    """
    Get proxy registry (host proxy + discovered lab proxies via Docker API)

    Resource URI: proxies://

    Returns:
        Formatted text table with all proxy information including:
        - Host proxy (always present)
        - Lab proxies (if available)
        - Type field: "host" or "gns3_internal"
    """
    proxies, status = await fetch_authorized_proxy_targets()
    if proxies is None:
        return (
            "Error: Complete authorized SSH proxy registry is unavailable. "
            f"No partial proxy list was returned ({status})."
        )
    return format_table(proxies, columns=["proxy_id", "hostname", "type", "url"])


async def list_proxy_sessions_impl(app: "IAppContext") -> str:
    """
    List all SSH sessions across all proxies (Multi-Proxy Aggregation v0.26.0)

    Queries host proxy + all discovered lab proxies and aggregates sessions.
    Unlike list_ssh_sessions_impl, this returns ALL sessions (not filtered by project).

    Resource URI: gns3://proxy/sessions

    Returns:
        Formatted text table of all SSH sessions with proxy details
    """
    inventories, status = await fetch_authorized_proxy_session_inventories()
    if inventories is None:
        return (
            "Error: Complete authorized SSH proxy inventory is unavailable. "
            f"No partial session list was returned ({status})."
        )
    sessions = []
    for proxy_info, proxy_sessions in inventories:
        for session in proxy_sessions:
            sessions.append(
                {
                    **session,
                    "proxy_id": proxy_info["proxy_id"],
                    "proxy_hostname": proxy_info["hostname"],
                    "proxy_type": proxy_info["type"],
                }
            )
    return format_table(
        sessions,
        columns=[
            "project_id",
            "node_name",
            "connected",
            "proxy_hostname",
            "proxy_type",
            "device_type",
        ],
    )


async def list_project_proxies_impl(app: "IAppContext", project_id: str) -> str:
    """
    List proxies for specific project (template-style resource)

    Resource URI: projects://{project_id}/proxies

    Returns:
        JSON array of proxy summaries for the specified project
    """
    if not _is_canonical_project_id(project_id):
        return json.dumps(
            {
                "status": "invalid_scope",
                "project_id": None,
                "error": "The project filter must be a canonical UUID.",
            },
            indent=2,
        )

    proxies, status = await fetch_authorized_proxy_targets()
    if proxies is None:
        return json.dumps(
            {
                "status": "incomplete",
                "project_id": project_id,
                "error_code": status,
                "error": "The complete authorized proxy registry could not be read.",
            },
            indent=2,
        )
    project_proxies = [proxy for proxy in proxies if proxy.get("project_id") == project_id]
    return json.dumps(project_proxies, indent=2)


async def get_proxy_impl(app: "IAppContext", proxy_id: str) -> str:
    """
    Get specific proxy details by proxy_id

    Resource URI: gns3://proxy/{proxy_id}

    Args:
        proxy_id: GNS3 node_id of the proxy

    Returns:
        JSON object with full proxy details
    """
    proxies, status = await fetch_authorized_proxy_targets()
    if proxies is None:
        return json.dumps(
            {
                "status": "incomplete",
                "error_code": status,
                "error": "The complete authorized proxy registry could not be read.",
            },
            indent=2,
        )
    for proxy in proxies:
        if proxy.get("proxy_id") == proxy_id:
            return json.dumps(proxy, indent=2)
    return create_error_response(
        error="Proxy not found",
        error_code=ErrorCode.PROXY_NOT_FOUND,
        details="The requested proxy ID is not present in the complete authorized registry.",
        suggested_action='Check available proxies with query_resource("proxies://")',
        context={
            "proxy_id": proxy_id,
            "available_proxies": [proxy.get("proxy_id") for proxy in proxies],
        },
    )
