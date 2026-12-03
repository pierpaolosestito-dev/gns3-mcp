"""Confirmed, bounded guest file upload over an existing SSH session."""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING, Any
from urllib.parse import quote
from uuid import UUID

import httpx

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import (
    mark_ssh_file_upload_dispatch,
    mark_ssh_file_upload_proxy_acknowledged,
    mark_ssh_file_upload_proxy_response,
)
from ssh_proxy_client import create_ssh_proxy_client
from ssh_proxy_state import recover_ssh_proxy_mapping, ssh_proxy_node_lock

if TYPE_CHECKING:
    from interfaces import IAppContext

_PLAN_KEY = secrets.token_bytes(32)
_MAX_UPLOAD_BYTES = 4 * 1024 * 1024
_MAX_BASE64_CHARS = ((_MAX_UPLOAD_BYTES + 2) // 3) * 4
_NODE_LIST_MAX_BYTES = 2 * 1024 * 1024
_PROJECT_LIST_MAX_BYTES = 2 * 1024 * 1024
_PROXY_RESPONSE_MAX_BYTES = 16 * 1024
_READ_DEADLINE_SECONDS = 15.0
_UPLOAD_DEADLINE_SECONDS = 120.0
_PROXY_POST_DRAIN_TIMEOUT_SECONDS = 60.0
_MAX_NODE_NAME_CHARS = 128
_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$")
_SCOPE = "sftp_session_directory"


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError(f"{field} must be a canonical UUID")
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _fingerprint(value: Any) -> str:
    return hmac.new(
        _PLAN_KEY, _canonical_json(value).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("proxy response contains duplicate JSON keys")
        result[key] = value
    return result


async def _read_response_json(response: httpx.Response) -> Any:
    body = bytearray()
    async for chunk in response.aiter_bytes():
        if len(body) + len(chunk) > _PROXY_RESPONSE_MAX_BYTES:
            raise ValueError("SSH proxy response exceeds its configured limit")
        body.extend(chunk)
    if not body:
        return None
    return json.loads(body, object_pairs_hook=_reject_duplicate_json_keys)


def _error(status: str, error_code: str, details: str, **context: Any) -> str:
    return json.dumps(
        {"status": status, "error_code": error_code, "details": details, **context},
        indent=2,
        ensure_ascii=False,
    )


def _consume_upload_task_result(task: asyncio.Task[Any]) -> None:
    try:
        task.exception()
    except asyncio.CancelledError:
        pass


def _proxy_upload_response_matches(
    payload: Any,
    status_code: int,
    expected_result: dict[str, Any],
) -> bool:
    if status_code != 200 or not isinstance(payload, dict):
        return False
    proxy_result = {key: value for key, value in expected_result.items() if key != "node_id"}
    return set(payload) == set(proxy_result) and all(
        payload.get(key) == value for key, value in proxy_result.items()
    )


async def _preflight(
    app: "IAppContext",
    *,
    project_id: str,
    node_id: str,
    filename: str,
    content_size: int,
    content_sha256: str,
) -> tuple[dict[str, Any] | None, str | None]:
    if getattr(app, "current_project_id", None) != project_id:
        return None, "The target project must be the currently selected GNS3 project."

    projects = await asyncio.wait_for(
        app.gns3.get_projects(max_response_bytes=_PROJECT_LIST_MAX_BYTES),
        timeout=_READ_DEADLINE_SECONDS,
    )
    if not isinstance(projects, list) or any(not isinstance(item, dict) for item in projects):
        return None, "The GNS3 project inventory is invalid or unavailable."
    project_matches = [item for item in projects if item.get("project_id") == project_id]
    if len(project_matches) != 1 or project_matches[0].get("status") != "opened":
        return None, "The exact target project must exist and be open."

    async def read_target_state() -> tuple[bool, list[dict[str, Any]]]:
        locked, nodes = await asyncio.gather(
            app.gns3.get_project_locked(project_id, max_response_bytes=4 * 1024),
            app.gns3.get_nodes(project_id, max_response_bytes=_NODE_LIST_MAX_BYTES),
        )
        if type(locked) is not bool:
            raise ValueError("GNS3 project lock state is invalid")
        if not isinstance(nodes, list) or any(not isinstance(item, dict) for item in nodes):
            raise ValueError("GNS3 node inventory is invalid")
        return locked, nodes

    locked, nodes = await asyncio.wait_for(
        read_target_state(), timeout=_READ_DEADLINE_SECONDS
    )
    if locked:
        return None, "The target project is locked."
    node_matches = [item for item in nodes if item.get("node_id") == node_id]
    if len(node_matches) != 1:
        return None, "node_id must identify exactly one node in the selected project."
    node = node_matches[0]
    node_name = node.get("name")
    if (
        not isinstance(node_name, str)
        or not node_name
        or len(node_name) > _MAX_NODE_NAME_CHARS
        or any(ord(char) < 32 or ord(char) == 127 for char in node_name)
    ):
        return None, "The target node name is invalid or unsupported."
    if node.get("status") != "started":
        return None, "The target GNS3 node must be started."

    proxy_url, owner_state = await recover_ssh_proxy_mapping(
        app, project_id, node_name, timeout_seconds=_READ_DEADLINE_SECONDS
    )
    if proxy_url is None:
        return None, f"The exact SSH proxy owner could not be established ({owner_state})."

    status_url = f"{proxy_url}/ssh/status/{quote(node_name, safe='')}"
    async with create_ssh_proxy_client(timeout=10.0) as client:
        async with client.stream(
            "GET", status_url, params={"project_id": project_id}
        ) as response:
            status_payload = await _read_response_json(response)
            status_code = response.status_code
    if (
        status_code != 200
        or not isinstance(status_payload, dict)
        or status_payload.get("connected") is not True
        or status_payload.get("node_name") != node_name
        or status_payload.get("project_id") != project_id
        or status_payload.get("device_type") != "linux"
    ):
        return None, (
            "The exact project/node SSH session must be connected with Netmiko device_type 'linux'; "
            "this setting does not independently prove the guest operating system."
        )
    session_id = status_payload.get("session_id")
    try:
        session_id = _canonical_uuid(session_id, "session_id")
    except ValueError:
        return None, "The proxy did not return a canonical SSH session UUID."

    plan = {
        "schema": "gns3-mcp-guest-sftp-upload-v1",
        "project_id": project_id,
        "node_id": node_id,
        "node_name": node_name,
        "session_id": session_id,
        "filename": filename,
        "size_bytes": content_size,
        "content_sha256": content_sha256,
        "remote_scope": _SCOPE,
        "overwrite": False,
    }
    return plan, None


async def ssh_file_upload_impl(
    app: "IAppContext",
    project_id: Any,
    node_id: Any,
    filename: Any,
    content_base64: Any,
    *,
    confirm: Any = False,
    expected_plan_sha256: Any = None,
) -> str:
    """Preview or confirm an upload into the SFTP session's initial directory."""
    try:
        exact_project_id = _canonical_uuid(project_id, "project_id")
        exact_node_id = _canonical_uuid(node_id, "node_id")
    except ValueError:
        return _error(
            "invalid_request",
            "invalid_identity",
            "project_id and node_id must be canonical UUIDs.",
        )
    if (
        not isinstance(filename, str)
        or not _FILENAME_RE.fullmatch(filename)
        or ".." in filename
    ):
        return _error(
            "invalid_request",
            "invalid_filename",
            "filename must be a safe basename of at most 128 ASCII characters.",
            project_id=exact_project_id,
            node_id=exact_node_id,
        )
    if not isinstance(content_base64, str) or len(content_base64) > _MAX_BASE64_CHARS:
        return _error(
            "limit_exceeded",
            "upload_limit_exceeded",
            f"content_base64 must encode at most {_MAX_UPLOAD_BYTES} bytes.",
            project_id=exact_project_id,
            node_id=exact_node_id,
        )
    if type(confirm) is not bool:
        return _error("invalid_request", "invalid_confirmation", "confirm must be boolean.")
    if expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[A-Fa-f0-9]{64}", expected_plan_sha256) is None
    ):
        return _error(
            "invalid_request",
            "invalid_confirmation",
            "expected_plan_sha256 must be a 64-character SHA-256 value.",
        )
    try:
        content = base64.b64decode(content_base64.encode("ascii"), validate=True)
    except (UnicodeEncodeError, ValueError, binascii.Error):
        return _error(
            "invalid_request",
            "invalid_base64",
            "content_base64 must contain canonical base64 data.",
            project_id=exact_project_id,
            node_id=exact_node_id,
        )
    if (
        len(content) > _MAX_UPLOAD_BYTES
        or base64.b64encode(content).decode("ascii") != content_base64
    ):
        return _error(
            "invalid_request",
            "invalid_base64",
            "Decoded content exceeds the byte limit or is not canonical base64.",
            project_id=exact_project_id,
            node_id=exact_node_id,
        )

    content_sha256 = hashlib.sha256(content).hexdigest()
    initial_node_name: str | None = None
    dispatched = False

    async def execute() -> str:
        nonlocal initial_node_name, dispatched
        # Resolve the name first so the common SSH-operation lock can cover the
        # complete re-read/confirmation/upload sequence.
        nodes = await asyncio.wait_for(
            app.gns3.get_nodes(
                exact_project_id, max_response_bytes=_NODE_LIST_MAX_BYTES
            ),
            timeout=_READ_DEADLINE_SECONDS,
        )
        if not isinstance(nodes, list) or any(not isinstance(item, dict) for item in nodes):
            return _error("failed", "node_inventory_unavailable", "GNS3 node inventory is invalid.")
        exact_nodes = [item for item in nodes if item.get("node_id") == exact_node_id]
        if len(exact_nodes) != 1 or not isinstance(exact_nodes[0].get("name"), str):
            return _error(
                "failed",
                "node_not_found",
                "node_id must identify exactly one named node in the selected project.",
                project_id=exact_project_id,
                node_id=exact_node_id,
            )
        initial_node_name = exact_nodes[0]["name"]
        async with ssh_proxy_node_lock(initial_node_name, exact_project_id):
            plan, error = await _preflight(
                app,
                project_id=exact_project_id,
                node_id=exact_node_id,
                filename=filename,
                content_size=len(content),
                content_sha256=content_sha256,
            )
            if plan is None:
                return _error(
                    "blocked",
                    "preflight_failed",
                    error or "The upload preflight could not be completed.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                )
            if plan["node_name"] != initial_node_name:
                return _error(
                    "blocked",
                    "node_identity_changed",
                    "The exact node name changed while the upload lock was being acquired; re-run the preview.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                )
            plan_sha256 = _fingerprint(plan)
            preview = {
                **plan,
                "status": "preview",
                "plan_sha256": plan_sha256,
                "limits": {
                    "max_upload_bytes": _MAX_UPLOAD_BYTES,
                    "proxy_response_bytes": _PROXY_RESPONSE_MAX_BYTES,
                    "operation_deadline_seconds": 45,
                },
                "limitations": [
                    "The upload uses only a basename in the server-normalized initial SFTP directory; no remote directory is caller-selectable.",
                    "The proxy device_type label is not independent proof of the guest OS.",
                    "The guest must run an SFTP subsystem; unsupported servers fail without a shell-command fallback.",
                    "SHA-256 is verified by reading the remote temporary file before publish; durable storage is not guaranteed by SFTP.",
                    "TFTP staging remains available for a guest-initiated pull workflow.",
                ],
                "next_action": "Review the exact node, session, basename and digest, then repeat with confirm=true and this plan_sha256.",
            }
            if not confirm:
                return json.dumps(preview, indent=2, ensure_ascii=False)
            if expected_plan_sha256 is None or not hmac.compare_digest(
                expected_plan_sha256.casefold(), plan_sha256
            ):
                return json.dumps(
                    {
                        **preview,
                        "status": "confirmation_required",
                        "error_code": "confirmation_mismatch",
                        "details": "Pass the exact plan_sha256 from the current preview; a changed node or SSH session requires a new preview.",
                    },
                    indent=2,
                    ensure_ascii=False,
                )
            try:
                ensure_mutations_allowed("bounded SSH SFTP guest file upload")
            except MutationPolicyError:
                return _error(
                    "blocked_by_policy",
                    "mutation_policy_denied",
                    "Guest file upload is blocked by the active mutation policy.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                    plan_sha256=plan_sha256,
                )

            proxy_url, owner_state = await recover_ssh_proxy_mapping(
                app, exact_project_id, plan["node_name"], timeout_seconds=_READ_DEADLINE_SECONDS
            )
            if proxy_url is None:
                return _error(
                    "blocked",
                    "ssh_proxy_owner_unavailable",
                    f"The exact SSH proxy owner could not be established ({owner_state}).",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                )
            encoded_node = base64.b64encode(plan["node_name"].encode("utf-8")).decode("ascii")
            headers = {
                "Content-Type": "application/octet-stream",
                "X-SSH-Project-ID": exact_project_id,
                "X-SSH-Node-Name-B64": encoded_node,
                "X-SSH-Session-ID": plan["session_id"],
                "X-SSH-File-Name": filename,
            }

            expected_result = {
                "status": "uploaded",
                "project_id": exact_project_id,
                "node_id": exact_node_id,
                "node_name": plan["node_name"],
                "session_id": plan["session_id"],
                "filename": filename,
                "size_bytes": len(content),
                "sha256": content_sha256,
                "remote_scope": _SCOPE,
            }

            async def dispatch_upload(client: httpx.AsyncClient) -> tuple[Any, int]:
                async with client.stream(
                    "POST", f"{proxy_url}/ssh/file-upload", headers=headers, content=content
                ) as response:
                    mark_ssh_file_upload_proxy_response(response.status_code)
                    payload = await _read_response_json(response)
                    if _proxy_upload_response_matches(
                        payload, response.status_code, expected_result
                    ):
                        mark_ssh_file_upload_proxy_acknowledged()
                    return payload, response.status_code

            try:
                async with create_ssh_proxy_client(timeout=60.0) as client:
                    dispatched = True
                    mark_ssh_file_upload_dispatch()
                    request_task = asyncio.create_task(dispatch_upload(client))
                    try:
                        payload, status_code = await asyncio.shield(request_task)
                    except asyncio.CancelledError:
                        drain_deadline = (
                            asyncio.get_running_loop().time()
                            + _PROXY_POST_DRAIN_TIMEOUT_SECONDS
                        )
                        while not request_task.done():
                            remaining = (
                                drain_deadline - asyncio.get_running_loop().time()
                            )
                            if remaining <= 0:
                                break
                            try:
                                await asyncio.wait_for(
                                    asyncio.shield(request_task), timeout=remaining
                                )
                            except asyncio.TimeoutError:
                                break
                            except asyncio.CancelledError:
                                continue
                            except Exception:
                                break
                        if not request_task.done():
                            request_task.cancel()
                            request_task.add_done_callback(_consume_upload_task_result)
                            try:
                                await asyncio.wait_for(
                                    asyncio.gather(request_task, return_exceptions=True),
                                    timeout=1.0,
                                )
                            except (asyncio.TimeoutError, asyncio.CancelledError):
                                pass
                        if request_task.done() and not request_task.cancelled():
                            try:
                                cancelled_payload, cancelled_status = request_task.result()
                            except Exception:
                                pass
                            else:
                                if _proxy_upload_response_matches(
                                    cancelled_payload, cancelled_status, expected_result
                                ):
                                    mark_ssh_file_upload_proxy_acknowledged()
                        raise
            except (httpx.TimeoutException, httpx.TransportError, TimeoutError):
                return _error(
                    "uncertain",
                    "upload_outcome_uncertain",
                    "The upload request was dispatched but its final response was not received; inspect the guest before retrying.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                    session_id=plan["session_id"],
                    content_sha256=content_sha256,
                )
            except Exception as exc:
                return _error(
                    "uncertain",
                    "upload_outcome_uncertain",
                    f"The upload request was dispatched but response verification failed ({type(exc).__name__}); inspect the guest before retrying.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                    session_id=plan["session_id"],
                    content_sha256=content_sha256,
                )
            if status_code != 200:
                detail = payload.get("detail") if isinstance(payload, dict) else None
                error_code = detail.get("error_code") if isinstance(detail, dict) else None
                if error_code == "outcome_uncertain":
                    return _error(
                        "uncertain",
                        error_code,
                        "The proxy could not determine whether the final rename completed; inspect the guest before retrying.",
                        project_id=exact_project_id,
                        node_id=exact_node_id,
                        filename=filename,
                        session_id=plan["session_id"],
                        content_sha256=content_sha256,
                    )
                return _error(
                    "failed",
                    error_code if isinstance(error_code, str) else "proxy_upload_failed",
                    "The SSH proxy rejected or could not verify the upload; no automatic retry was attempted.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                    session_id=plan["session_id"],
                )

            if not _proxy_upload_response_matches(payload, status_code, expected_result):
                return _error(
                    "uncertain",
                    "upload_response_mismatch",
                    "The proxy response did not match the confirmed upload plan; inspect the guest before retrying.",
                    project_id=exact_project_id,
                    node_id=exact_node_id,
                    filename=filename,
                    session_id=plan["session_id"],
                    content_sha256=content_sha256,
                )
            return json.dumps(
                {
                    **expected_result,
                    "verification": "remote_temporary_file_readback_sha256",
                    "plan_sha256": plan_sha256,
                    "durability": "not_guaranteed_by_sftp",
                },
                indent=2,
                ensure_ascii=False,
            )

    try:
        return await asyncio.wait_for(execute(), timeout=_UPLOAD_DEADLINE_SECONDS)
    except TimeoutError:
        return _error(
            "uncertain" if dispatched else "timeout",
            "upload_outcome_uncertain" if dispatched else "preflight_timeout",
            "The bounded upload workflow exceeded its deadline; inspect the guest before retrying."
            if dispatched
            else "The read-only preflight exceeded its deadline; no upload was dispatched.",
            project_id=exact_project_id,
            node_id=exact_node_id,
            filename=filename,
        )
    except Exception as exc:
        return _error(
            "uncertain" if dispatched else "failed",
            "upload_outcome_uncertain" if dispatched else "preflight_failed",
            f"The workflow failed ({type(exc).__name__})."
            + (" Inspect the guest before retrying." if dispatched else " No upload was dispatched."),
            project_id=exact_project_id,
            node_id=exact_node_id,
            filename=filename,
        )
