"""
TFTP Management Tools

CRUD-style tool for managing files on SSH proxy TFTP server.
HTTP file management uses the authenticated proxy API. UDP TFTP is disabled by
default and, when enabled, serves files read-only from the confined TFTP root.
"""

import asyncio
import base64
import json
import logging
import os
import re
from typing import TYPE_CHECKING, Literal

import httpx
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_proxy_operation_dispatch, mark_proxy_operation_response
from ssh_proxy_client import create_ssh_proxy_client

if TYPE_CHECKING:
    from interfaces import IAppContext

logger = logging.getLogger(__name__)

# SSH Proxy API URL (defaults to GNS3 host IP)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")
DEFAULT_MAX_TFTP_FILE_BYTES = 16 * 1024 * 1024
MAX_TFTP_FILE_BYTES = int(os.getenv("TFTP_MAX_FILE_BYTES", str(DEFAULT_MAX_TFTP_FILE_BYTES)))
if MAX_TFTP_FILE_BYTES < 1 or MAX_TFTP_FILE_BYTES > DEFAULT_MAX_TFTP_FILE_BYTES:
    raise RuntimeError("TFTP_MAX_FILE_BYTES must be between 1 and 16777216")
_MAX_TFTP_MUTATION_RESPONSE_BYTES = 16 * 1024
_TFTP_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)


def _valid_tftp_filename(filename: str | None) -> bool:
    return bool(
        isinstance(filename, str)
        and _TFTP_FILENAME_RE.fullmatch(filename)
        and filename not in {".", ".."}
        and ".." not in filename
    )


def _tftp_mutation_result(
    *,
    action: Literal["upload", "delete"],
    status: str,
    phase: Literal["preflight", "dispatch", "response"],
    filename: str | None,
    content: bytes | None,
    overwrite: bool,
    failure_category: str | None = None,
    response_status_code: int | None = None,
) -> str:
    result: dict[str, object] = {
        "operation": "tftp_mutation",
        "action": action,
        "status": status,
        "phase": phase,
        "remote_state_verified": False,
        "causality_established": False,
    }
    if _valid_tftp_filename(filename):
        result["filename"] = filename
    if action == "upload":
        result["overwrite"] = overwrite
        if isinstance(content, bytes) and len(content) <= MAX_TFTP_FILE_BYTES:
            result["requested_bytes"] = len(content)
    if failure_category is not None:
        result["failure_category"] = failure_category
    if response_status_code is not None:
        result["response_status_code"] = response_status_code
    return json.dumps(result, indent=2)


def _reject_duplicate_json_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key")
        result[key] = value
    return result


def _reject_json_constant(_value: str):
    raise ValueError("non-finite JSON number")


def _valid_tftp_mutation_acknowledgement(
    payload: object,
    *,
    action: Literal["upload", "delete"],
    filename: str,
    content: bytes | None,
) -> bool:
    if not isinstance(payload, dict):
        return False
    allowed_fields = {
        "success",
        "action",
        "files",
        "message",
        "error",
        "file_count",
        "total_bytes",
        "max_file_bytes",
        "max_total_bytes",
        "max_files",
        "udp_enabled",
    }
    if set(payload) - allowed_fields:
        return False
    expected_message = (
        f"Uploaded {filename} ({len(content)} bytes)"
        if action == "upload" and isinstance(content, bytes)
        else f"Deleted {filename}"
    )
    if (
        payload.get("success") is not True
        or payload.get("action") != action
        or payload.get("message") != expected_message
        or payload.get("error") is not None
        or payload.get("files") is not None
        or payload.get("udp_enabled") is not None
    ):
        return False
    bounds = {
        "file_count": 4096,
        "total_bytes": 16 * 1024 * 1024 * 1024,
        "max_file_bytes": DEFAULT_MAX_TFTP_FILE_BYTES,
        "max_total_bytes": 16 * 1024 * 1024 * 1024,
        "max_files": 4096,
    }
    for field, maximum in bounds.items():
        value = payload.get(field)
        if value is not None and (type(value) is not int or not 0 <= value <= maximum):
            return False
    return True


async def _tftp_mutation_impl(
    action: Literal["upload", "delete"],
    filename: str | None,
    content: bytes | None,
    overwrite: bool,
) -> str:
    try:
        ensure_mutations_allowed(f"TFTP {action} on the SSH proxy")
    except MutationPolicyError:
        return _tftp_mutation_result(
            action=action,
            status="blocked",
            phase="preflight",
            filename=filename,
            content=content,
            overwrite=overwrite,
            failure_category="mutation_policy_blocked",
        )

    if not _valid_tftp_filename(filename):
        return _tftp_mutation_result(
            action=action,
            status="invalid_input",
            phase="preflight",
            filename=filename,
            content=content,
            overwrite=overwrite,
            failure_category="invalid_filename",
        )
    if action == "upload" and content is None:
        return _tftp_mutation_result(
            action=action,
            status="invalid_input",
            phase="preflight",
            filename=filename,
            content=content,
            overwrite=overwrite,
            failure_category="content_missing",
        )
    if action == "upload" and len(content) > MAX_TFTP_FILE_BYTES:
        return _tftp_mutation_result(
            action=action,
            status="invalid_input",
            phase="preflight",
            filename=filename,
            content=content,
            overwrite=overwrite,
            failure_category="content_too_large",
        )

    dispatch_started = False
    response_status_code: int | None = None
    try:
        timeout = httpx.Timeout(60.0)
        async with create_ssh_proxy_client(timeout=timeout) as client:
            dispatch_started = True
            if action == "upload":
                request = client.stream(
                    "PUT",
                    f"{SSH_PROXY_URL}/tftp/file",
                    params={"filename": filename, "overwrite": overwrite},
                    content=content,
                    headers={"Content-Type": "application/octet-stream"},
                )
            else:
                request = client.stream(
                    "POST",
                    f"{SSH_PROXY_URL}/tftp",
                    json={"action": "delete", "filename": filename},
                )
            mark_proxy_operation_dispatch("tftp_mutation", action)
            async with request as response:
                response_status_code = response.status_code
                mark_proxy_operation_response(
                    "tftp_mutation", action, response_status_code
                )
                if response_status_code == 409 and action == "upload" and not overwrite:
                    return _tftp_mutation_result(
                        action=action,
                        status="destination_exists",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        response_status_code=response_status_code,
                    )
                if response_status_code == 404 and action == "delete":
                    return _tftp_mutation_result(
                        action=action,
                        status="not_found",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        response_status_code=response_status_code,
                    )
                if 400 <= response_status_code < 500:
                    return _tftp_mutation_result(
                        action=action,
                        status="failed",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_rejected",
                        response_status_code=response_status_code,
                    )
                if response_status_code >= 500:
                    return _tftp_mutation_result(
                        action=action,
                        status="uncertain",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_server_error",
                        response_status_code=response_status_code,
                    )
                if response_status_code != 200:
                    return _tftp_mutation_result(
                        action=action,
                        status="uncertain",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_response_invalid",
                        response_status_code=response_status_code,
                    )
                declared_length = response.headers.get("content-length")
                if (
                    declared_length is not None
                    and declared_length.isascii()
                    and declared_length.isdigit()
                    and int(declared_length, 10) > _MAX_TFTP_MUTATION_RESPONSE_BYTES
                ):
                    return _tftp_mutation_result(
                        action=action,
                        status="uncertain",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_response_over_limit",
                        response_status_code=response_status_code,
                    )
                media_type = response.headers.get("content-type", "").split(";", 1)[0].strip().lower()
                if media_type != "application/json":
                    return _tftp_mutation_result(
                        action=action,
                        status="uncertain",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_response_invalid",
                        response_status_code=response_status_code,
                    )
                body = bytearray()
                async for chunk in response.aiter_bytes():
                    if len(body) + len(chunk) > _MAX_TFTP_MUTATION_RESPONSE_BYTES:
                        return _tftp_mutation_result(
                            action=action,
                            status="uncertain",
                            phase="response",
                            filename=filename,
                            content=content,
                            overwrite=overwrite,
                            failure_category="proxy_response_over_limit",
                            response_status_code=response_status_code,
                        )
                    body.extend(chunk)
                try:
                    payload = json.loads(
                        bytes(body).decode("utf-8"),
                        object_pairs_hook=_reject_duplicate_json_keys,
                        parse_constant=_reject_json_constant,
                    )
                except (UnicodeError, ValueError, TypeError, RecursionError):
                    payload = None
                if not _valid_tftp_mutation_acknowledgement(
                    payload,
                    action=action,
                    filename=filename,
                    content=content,
                ):
                    return _tftp_mutation_result(
                        action=action,
                        status="uncertain",
                        phase="response",
                        filename=filename,
                        content=content,
                        overwrite=overwrite,
                        failure_category="proxy_response_invalid",
                        response_status_code=response_status_code,
                    )
                return _tftp_mutation_result(
                    action=action,
                    status="acknowledged",
                    phase="response",
                    filename=filename,
                    content=content,
                    overwrite=overwrite,
                    response_status_code=response_status_code,
                )
    except asyncio.CancelledError:
        raise
    except Exception:
        if response_status_code is not None:
            return _tftp_mutation_result(
                action=action,
                status="uncertain",
                phase="response",
                filename=filename,
                content=content,
                overwrite=overwrite,
                failure_category="transport_outcome_unknown",
                response_status_code=response_status_code,
            )
        if dispatch_started:
            return _tftp_mutation_result(
                action=action,
                status="uncertain",
                phase="dispatch",
                filename=filename,
                content=content,
                overwrite=overwrite,
                failure_category="transport_outcome_unknown",
            )
        return _tftp_mutation_result(
            action=action,
            status="failed",
            phase="preflight",
            filename=filename,
            content=content,
            overwrite=overwrite,
            failure_category="proxy_unavailable_before_dispatch",
        )


async def tftp_impl(
    app: "IAppContext",
    action: Literal["list", "upload", "download", "delete", "status"],
    filename: str | None = None,
    content: bytes | None = None,
    overwrite: bool = False,
) -> str:
    """
    TFTP management implementation

    Args:
        app: Application context
        action: TFTP action to perform
        filename: Filename for upload/download/delete
        content: File content for upload (raw bytes)
        overwrite: Must be true to replace an existing TFTP file

    Returns:
        JSON response from SSH proxy TFTP endpoint
    """
    if action in {"upload", "delete"}:
        return await _tftp_mutation_impl(action, filename, content, overwrite)

    try:
        if action == "download" and not _valid_tftp_filename(filename):
            return json.dumps({"success": False, "action": action, "error": "A safe ASCII basename is required"}, indent=2)

        timeout = httpx.Timeout(60.0)
        async with create_ssh_proxy_client(timeout=timeout) as client:
            if action == "download":
                async with client.stream(
                    "GET", f"{SSH_PROXY_URL}/tftp/file", params={"filename": filename}
                ) as response:
                    response.raise_for_status()
                    declared_length = response.headers.get("content-length")
                    if declared_length and int(declared_length) > MAX_TFTP_FILE_BYTES:
                        return json.dumps({"success": False, "action": action, "error": "file exceeds TFTP_MAX_FILE_BYTES"}, indent=2)
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        if len(data) + len(chunk) > MAX_TFTP_FILE_BYTES:
                            return json.dumps({"success": False, "action": action, "error": "file exceeds TFTP_MAX_FILE_BYTES"}, indent=2)
                        data.extend(chunk)
                    return json.dumps(
                        {
                            "success": True,
                            "action": "download",
                            "filename": filename,
                            "size_bytes": len(data),
                            "content": base64.b64encode(data).decode("ascii"),
                        },
                        indent=2,
                    )

            request_data = {"action": action}
            if filename is not None:
                request_data["filename"] = filename
            response = await client.post(f"{SSH_PROXY_URL}/tftp", json=request_data)
            response.raise_for_status()
            return json.dumps(response.json(), indent=2)

    except httpx.HTTPStatusError as e:
        logger.warning("[TFTP] Proxy returned HTTP %s for %s", e.response.status_code, action)
        return json.dumps(
            {
                "success": False,
                "action": action,
                "error": f"TFTP proxy returned HTTP {e.response.status_code}",
            },
            indent=2,
        )

    except Exception as e:
        logger.warning("[TFTP] %s failed (%s)", action, type(e).__name__)
        return json.dumps({"success": False, "action": action, "error": "TFTP request failed"}, indent=2)
