"""
Session-related MCP Resources

Handles resources for console and SSH sessions, including history and buffers.
"""

import asyncio
import json
import math
import os
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, List
from urllib.parse import quote
from uuid import UUID

import httpx
from error_utils import create_error_response
from models import ErrorCode
from tabulate import tabulate
from ssh_proxy_client import create_ssh_proxy_client, request_bounded_json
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
_CONSOLE_NODES_MAX_RESPONSE_BYTES = 8 * 1024 * 1024
_CONSOLE_NODES_MAX_RECORDS = 20_000
_CONSOLE_SESSIONS_MAX_RECORDS = 5_000
_PROXY_STATUS_MAX_RESPONSE_BYTES = 64 * 1024
_SSH_STATUS_MAX_RESPONSE_BYTES = 256 * 1024
_SSH_HISTORY_MAX_RESPONSE_BYTES = 4 * 1024 * 1024
_SSH_BUFFER_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_SSH_RESOURCE_OUTPUT_MAX_BYTES = 4 * 1024 * 1024
_SSH_POINT_READ_TIMEOUT_SECONDS = 10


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


def _is_canonical_uuid(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return str(UUID(value)) == value
    except (ValueError, TypeError, AttributeError):
        return False


def _is_canonical_project_id(value: Any) -> bool:
    return _is_canonical_uuid(value)


def _safe_text(value: Any, *, max_length: int, allow_empty: bool = True) -> bool:
    return (
        isinstance(value, str)
        and len(value) <= max_length
        and (allow_empty or bool(value))
        and not any(
            ord(character) < 0x20
            or ord(character) == 0x7F
            or 0xD800 <= ord(character) <= 0xDFFF
            for character in value
        )
    )


def _safe_node_name(value: Any) -> bool:
    return _safe_text(value, max_length=128, allow_empty=False)


def _utf8_size(value: Any) -> int | None:
    if not isinstance(value, str):
        return None
    try:
        return len(value.encode("utf-8"))
    except UnicodeError:
        return None


def _safe_timestamp(value: Any, *, optional: bool = False) -> bool:
    if optional and value is None:
        return True
    if not _safe_text(value, max_length=64, allow_empty=False):
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return False
    return True


def _json_resource(payload: Any) -> str:
    try:
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )
        encoded_size = len(encoded.encode("utf-8"))
    except (TypeError, ValueError, UnicodeError):
        encoded = ""
        encoded_size = _SSH_RESOURCE_OUTPUT_MAX_BYTES + 1
    if encoded_size > _SSH_RESOURCE_OUTPUT_MAX_BYTES:
        encoded = ""
    if not encoded:
        return json.dumps(
            {"status": "error", "error": "resource_output_exceeds_limit"},
            separators=(",", ":"),
        )
    return encoded


def _safe_console_session(session_id: Any, info: Any) -> dict[str, Any] | None:
    if not isinstance(info, dict) or not _safe_text(session_id, max_length=64, allow_empty=False):
        return None
    node_name = info.get("node_name")
    connected = info.get("connected")
    host = info.get("host")
    port = info.get("port")
    buffer_size = info.get("buffer_size")
    reconnects = info.get("reconnects")
    created_at = info.get("created_at")
    if (
        not _safe_node_name(node_name)
        or type(connected) is not bool
        or (host is not None and not _safe_text(host, max_length=253))
        or (port is not None and (type(port) is not int or not 1 <= port <= 65535))
        or type(buffer_size) is not int
        or not 0 <= buffer_size <= 64 * 1024 * 1024
        or type(reconnects) is not int
        or not 0 <= reconnects <= 1_000_000
        or not _safe_timestamp(created_at)
    ):
        return None
    return {
        "session_id": session_id,
        "node_name": node_name,
        "connected": connected,
        "host": host,
        "port": port,
        "buffer_size": buffer_size,
        "reconnects": reconnects,
        "created_at": created_at,
    }


def _bounded_console_table(records: list[dict[str, Any]], total_count: int) -> str:
    columns = [
        "node_name",
        "connected",
        "host",
        "port",
        "buffer_size",
        "reconnects",
        "created_at",
    ]
    candidates = records[:_CONSOLE_SESSIONS_MAX_RECORDS]

    def render(count: int) -> str:
        table = format_table(candidates[:count], columns)
        record_omitted = max(0, total_count - _CONSOLE_SESSIONS_MAX_RECORDS)
        output_omitted = max(0, min(total_count, _CONSOLE_SESSIONS_MAX_RECORDS) - count)
        omitted = record_omitted + output_omitted
        if omitted:
            table += (
                f"\n\nPartial console sessions: returned {count} of {total_count}; "
                f"omitted {omitted} ({record_omitted} record-limit, {output_omitted} output-limit); "
                f"limits {_CONSOLE_SESSIONS_MAX_RECORDS} records and "
                f"{_SSH_RESOURCE_OUTPUT_MAX_BYTES} UTF-8 bytes."
            )
        return table

    low, high = 0, len(candidates)
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = render(middle)
        if len(candidate.encode("utf-8")) <= _SSH_RESOURCE_OUTPUT_MAX_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    return best or "Console session output could not fit within its configured limit."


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
    if project_id is not None and not _is_canonical_project_id(project_id):
        return "Error: project filter must be a canonical UUID."
    try:
        project_node_names: set[str] | None = None
        if project_id is not None:
            nodes_data = await asyncio.wait_for(
                app.gns3.get_nodes(
                    project_id,
                    max_response_bytes=_CONSOLE_NODES_MAX_RESPONSE_BYTES,
                ),
                timeout=20,
            )
            if not isinstance(nodes_data, list) or len(nodes_data) > _CONSOLE_NODES_MAX_RECORDS:
                return "Error: project node inventory is incomplete or exceeds its configured limit."
            project_node_names = set()
            for node in nodes_data:
                if not isinstance(node, dict) or not _safe_node_name(node.get("name")):
                    return "Error: project node inventory contains an invalid record."
                project_node_names.add(node["name"])

        session_map = app.console.list_sessions()
        if not isinstance(session_map, dict):
            return "Error: local console session inventory is invalid."
        total_count = 0
        records: list[dict[str, Any]] = []
        for session_id, info in session_map.items():
            if not isinstance(info, dict) or not _safe_node_name(info.get("node_name")):
                return "Error: local console session inventory contains an invalid record."
            if project_node_names is not None and info["node_name"] not in project_node_names:
                continue
            total_count += 1
            if len(records) < _CONSOLE_SESSIONS_MAX_RECORDS:
                record = _safe_console_session(session_id, info)
                if record is None:
                    return "Error: local console session inventory contains an invalid record."
                records.append(record)
        records.sort(key=lambda item: (item["created_at"], item["node_name"], item["session_id"]))
        return _bounded_console_table(records, total_count)
    except Exception:
        return "Error: Failed to list console sessions; raw diagnostics are omitted."


async def get_console_session_impl(app: "IAppContext", node_name: str) -> str:
    """
    Get console session status for a specific node

    Resource URI: gns3://sessions/console/{node_name}

    Args:
        node_name: Name of the node

    Returns:
        JSON object with console session status
    """
    if not _safe_node_name(node_name):
        return _json_resource({"status": "error", "error": "invalid_node_name"})
    try:
        session_id = app.console.get_session_id(node_name)
        session_map = app.console.list_sessions()
        session_info = session_map.get(session_id) if session_id else None
        if session_info is None:
            return _json_resource(
                {
                    "connected": False,
                    "node_name": node_name,
                    "session_id": None,
                    "host": None,
                    "port": None,
                    "buffer_size": 0,
                    "reconnects": 0,
                    "created_at": None,
                }
            )
        safe_info = _safe_console_session(session_id, session_info)
        if safe_info is None or safe_info["node_name"] != node_name:
            return _json_resource({"status": "error", "error": "invalid_console_session_record"})
        return _json_resource(safe_info)
    except Exception:
        return _json_resource(
            {
                "status": "error",
                "error": "console_session_read_failed",
                "details": "Raw diagnostics are omitted.",
            }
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


def _ssh_resource_scope(app: "IAppContext", node_name: str) -> tuple[str | None, str | None]:
    project_id = getattr(app, "current_project_id", None)
    if not _is_canonical_project_id(project_id):
        return None, "Select a project with a canonical UUID before reading SSH session data."
    if not _safe_node_name(node_name):
        return None, "The requested node name is invalid."
    return project_id, None


def _safe_ssh_status(payload: Any, project_id: str, node_name: str) -> dict[str, Any] | None:
    if (
        not isinstance(payload, dict)
        or payload.get("node_name") != node_name
        or payload.get("project_id") != project_id
    ):
        return None
    connected = payload.get("connected")
    session_id = payload.get("session_id")
    device_type = payload.get("device_type")
    host = payload.get("host")
    buffer_size = payload.get("buffer_size")
    total_commands = payload.get("total_commands")
    created_at = payload.get("created_at")
    persist = payload.get("persist")
    if (
        type(connected) is not bool
        or (session_id is not None and not _is_canonical_uuid(session_id))
        or (device_type is not None and not _safe_text(device_type, max_length=64))
        or (host is not None and not _safe_text(host, max_length=253))
        or type(buffer_size) is not int
        or not 0 <= buffer_size <= 64 * 1024 * 1024
        or type(total_commands) is not int
        or not 0 <= total_commands <= 1_000
        or not _safe_timestamp(created_at, optional=True)
        or type(persist) is not bool
        or persist
    ):
        return None
    return {
        "connected": connected,
        "node_name": node_name,
        "project_id": project_id,
        "session_id": session_id,
        "device_type": device_type,
        "host": host,
        "buffer_size": buffer_size,
        "total_commands": total_commands,
        "created_at": created_at,
        "persist": persist,
    }


def _safe_ssh_history(payload: Any, project_id: str, node_name: str, limit: int) -> dict[str, Any] | None:
    if (
        not isinstance(payload, dict)
        or payload.get("node_name") != node_name
        or payload.get("project_id") != project_id
        or not isinstance(payload.get("jobs"), list)
        or len(payload["jobs"]) > limit
    ):
        return None
    total_commands = payload.get("total_commands")
    if type(total_commands) is not int or not len(payload["jobs"]) <= total_commands <= 1_000:
        return None
    jobs: list[dict[str, Any]] = []
    for job in payload["jobs"]:
        if not isinstance(job, dict):
            return None
        job_id = job.get("job_id")
        command = job.get("command")
        status = job.get("status")
        started_at = job.get("started_at")
        completed_at = job.get("completed_at")
        execution_time = job.get("execution_time")
        output_size = job.get("output_size")
        output_truncated = job.get("output_truncated")
        output_evicted = job.get("output_evicted")
        if (
            not _is_canonical_uuid(job_id)
            or not isinstance(command, str)
            or len(command) > 16 * 1024
            or _utf8_size(command) is None
            or _utf8_size(command) > 16 * 1024
            or not isinstance(status, str)
            or status not in {"running", "completed", "failed"}
            or not _safe_timestamp(started_at)
            or not _safe_timestamp(completed_at, optional=True)
            or (
                execution_time is not None
                and (
                    type(execution_time) not in {int, float}
                    or not 0 <= execution_time <= 31_536_000
                    or (isinstance(execution_time, float) and not math.isfinite(execution_time))
                )
            )
            or type(output_size) is not int
            or not 0 <= output_size <= 64 * 1024 * 1024
            or type(output_truncated) is not bool
            or type(output_evicted) is not bool
        ):
            return None
        jobs.append(
            {
                "job_id": job_id,
                "command": command,
                "status": status,
                "started_at": started_at,
                "completed_at": completed_at,
                "execution_time": execution_time,
                "output_size": output_size,
                "output_truncated": output_truncated,
                "output_evicted": output_evicted,
            }
        )
    return {
        "node_name": node_name,
        "project_id": project_id,
        "total_commands": total_commands,
        "jobs": jobs,
    }


def _safe_ssh_buffer(payload: Any, project_id: str, node_name: str) -> dict[str, Any] | None:
    if (
        not isinstance(payload, dict)
        or payload.get("node_name") != node_name
        or payload.get("project_id") != project_id
    ):
        return None
    output = payload.get("output")
    output_truncated = payload.get("output_truncated")
    retention_truncated = payload.get("buffer_retention_truncated")
    cursor_advanced = payload.get("diff_cursor_advanced")
    buffer_size = payload.get("buffer_size")
    if (
        not isinstance(output, str)
        or _utf8_size(output) is None
        or _utf8_size(output) > 256 * 1024
        or type(output_truncated) is not bool
        or type(retention_truncated) is not bool
        or (cursor_advanced is not None and type(cursor_advanced) is not bool)
        or type(buffer_size) is not int
        or not 0 <= buffer_size <= 64 * 1024 * 1024
    ):
        return None
    return {
        "node_name": node_name,
        "project_id": project_id,
        "output": output,
        "output_truncated": output_truncated,
        "buffer_retention_truncated": retention_truncated,
        "diff_cursor_advanced": cursor_advanced,
        "buffer_size": buffer_size,
    }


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
    project_id, scope_error = _ssh_resource_scope(app, node_name)
    if scope_error:
        return _json_resource({"status": "invalid_scope", "error": scope_error})
    try:
        proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
        if proxy_url is None:
            if owner_state == "not_found":
                return _json_resource(
                    {"connected": False, "project_id": project_id, "node_name": node_name}
                )
            return _json_resource({"status": "incomplete", "error_code": owner_state})
        async with create_ssh_proxy_client(timeout=_SSH_POINT_READ_TIMEOUT_SECONDS) as client:
            status_code, payload = await asyncio.wait_for(
                request_bounded_json(
                    client,
                    "GET",
                    f"{proxy_url}/ssh/status/{quote(node_name, safe='')}",
                    max_bytes=_SSH_STATUS_MAX_RESPONSE_BYTES,
                    params={"project_id": project_id},
                ),
                timeout=_SSH_POINT_READ_TIMEOUT_SECONDS,
            )
        if status_code != 200:
            return _json_resource(
                {"status": "upstream_error", "http_status": status_code, "node_name": node_name}
            )
        safe_result = _safe_ssh_status(payload, project_id, node_name)
        if safe_result is None:
            return _json_resource({"status": "error", "error": "invalid_ssh_status_response"})
        safe_result["proxy_url"] = proxy_url
        return _json_resource(safe_result)
    except Exception:
        return _json_resource(
            {
                "status": "error",
                "error": "ssh_status_read_failed",
                "details": "Raw diagnostics are omitted.",
            }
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
    project_id, scope_error = _ssh_resource_scope(app, node_name)
    if scope_error:
        return _json_resource({"status": "invalid_scope", "error": scope_error})
    if type(limit) is not int or not 1 <= limit <= 100:
        return _json_resource({"status": "invalid_input", "error": "limit_must_be_between_1_and_100"})
    if search is not None and (
        not isinstance(search, str)
        or len(search) > 256
        or _utf8_size(search) is None
        or _utf8_size(search) > 1024
    ):
        return _json_resource({"status": "invalid_input", "error": "invalid_search_filter"})
    try:
        proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
        if proxy_url is None:
            return _json_resource({"status": "incomplete", "error_code": owner_state})
        params: dict[str, Any] = {"limit": limit, "project_id": project_id}
        if search is not None:
            params["search"] = search
        async with create_ssh_proxy_client(timeout=_SSH_POINT_READ_TIMEOUT_SECONDS) as client:
            status_code, payload = await asyncio.wait_for(
                request_bounded_json(
                    client,
                    "GET",
                    f"{proxy_url}/ssh/history/{quote(node_name, safe='')}",
                    max_bytes=_SSH_HISTORY_MAX_RESPONSE_BYTES,
                    params=params,
                ),
                timeout=_SSH_POINT_READ_TIMEOUT_SECONDS,
            )
        if status_code != 200:
            return _json_resource(
                {"status": "upstream_error", "http_status": status_code, "node_name": node_name}
            )
        safe_result = _safe_ssh_history(payload, project_id, node_name, limit)
        if safe_result is None:
            return _json_resource({"status": "error", "error": "invalid_ssh_history_response"})
        safe_result["proxy_url"] = proxy_url
        return _json_resource(safe_result)
    except Exception:
        return _json_resource(
            {
                "status": "error",
                "error": "ssh_history_read_failed",
                "details": "Raw diagnostics are omitted.",
            }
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
    project_id, scope_error = _ssh_resource_scope(app, node_name)
    if scope_error:
        return _json_resource({"status": "invalid_scope", "error": scope_error})
    if not isinstance(mode, str) or mode not in {"diff", "last_page", "num_pages", "all"}:
        return _json_resource({"status": "invalid_input", "error": "invalid_buffer_mode"})
    if type(pages) is not int or not 1 <= pages <= 100:
        return _json_resource({"status": "invalid_input", "error": "pages_must_be_between_1_and_100"})
    if pages != 1 and mode != "num_pages":
        return _json_resource(
            {"status": "invalid_input", "error": "pages_only_applies_to_num_pages_mode"}
        )
    try:
        proxy_url, owner_state = await recover_ssh_proxy_mapping(app, project_id, node_name)
        if proxy_url is None:
            return _json_resource({"status": "incomplete", "error_code": owner_state})
        async with create_ssh_proxy_client(timeout=_SSH_POINT_READ_TIMEOUT_SECONDS) as client:
            status_code, payload = await asyncio.wait_for(
                request_bounded_json(
                    client,
                    "POST",
                    f"{proxy_url}/ssh/read_buffer",
                    max_bytes=_SSH_BUFFER_MAX_RESPONSE_BYTES,
                    params={"project_id": project_id},
                    json_body={"node_name": node_name, "mode": mode, "pages": pages},
                ),
                timeout=_SSH_POINT_READ_TIMEOUT_SECONDS,
            )
        if status_code != 200:
            return _json_resource(
                {"status": "upstream_error", "http_status": status_code, "node_name": node_name}
            )
        safe_result = _safe_ssh_buffer(payload, project_id, node_name)
        if safe_result is None:
            return _json_resource({"status": "error", "error": "invalid_ssh_buffer_response"})
        safe_result["proxy_url"] = proxy_url
        return _json_resource(safe_result)
    except Exception:
        return _json_resource(
            {
                "status": "error",
                "error": "ssh_buffer_read_failed",
                "details": "Raw diagnostics are omitted.",
            }
        )


async def get_proxy_status_impl(app: "IAppContext") -> str:
    """
    Get SSH proxy service status

    Resource URI: gns3://proxy/status

    Returns:
        JSON object with proxy service status
    """
    async with httpx.AsyncClient(
        timeout=_SSH_POINT_READ_TIMEOUT_SECONDS,
        follow_redirects=False,
        trust_env=False,
    ) as client:
        try:
            status_code, data = await asyncio.wait_for(
                request_bounded_json(
                    client,
                    "GET",
                    f"{SSH_PROXY_URL.rstrip('/')}/health",
                    max_bytes=_PROXY_STATUS_MAX_RESPONSE_BYTES,
                ),
                timeout=_SSH_POINT_READ_TIMEOUT_SECONDS,
            )
            if status_code != 200:
                return _json_resource(
                    {
                        "status": "unhealthy",
                        "error": "Non-200 response from health check",
                        "http_status": status_code,
                    }
                )
            if not isinstance(data, dict):
                return _json_resource({"status": "unhealthy", "error": "invalid_health_response"})
            version = data.get("version", "unknown")
            if not _safe_text(version, max_length=64, allow_empty=False):
                return _json_resource({"status": "unhealthy", "error": "invalid_health_response"})
            return _json_resource({"status": "running", "version": version, "health": "healthy"})
        except Exception:
            return _json_resource(
                {
                    "status": "unreachable",
                    "error": "The authorized SSH proxy health endpoint could not be read.",
                    "suggestion": "Ensure SSH proxy service is running: docker ps | grep gns3-ssh-proxy",
                }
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
