"""
TFTP Management Tools

CRUD-style tool for managing files on SSH proxy TFTP server.
HTTP file management uses the authenticated proxy API. UDP TFTP is disabled by
default and, when enabled, serves files read-only from the confined TFTP root.
"""

import base64
import json
import logging
import os
import re
from typing import TYPE_CHECKING, Literal

import httpx
from mutation_policy import ensure_mutations_allowed
from ssh_proxy_client import SSH_PROXY_AUTH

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
_TFTP_FILENAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z", re.ASCII)


def _valid_tftp_filename(filename: str | None) -> bool:
    return bool(
        isinstance(filename, str)
        and _TFTP_FILENAME_RE.fullmatch(filename)
        and filename not in {".", ".."}
        and ".." not in filename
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
    try:
        if action in {"upload", "delete"}:
            ensure_mutations_allowed(f"TFTP {action} on the SSH proxy")

        if action in {"upload", "download", "delete"} and not _valid_tftp_filename(filename):
            return json.dumps({"success": False, "action": action, "error": "A safe ASCII basename is required"}, indent=2)

        if action == "upload":
            if content is None:
                return json.dumps({"success": False, "action": action, "error": "content bytes are required"}, indent=2)
            if len(content) > MAX_TFTP_FILE_BYTES:
                return json.dumps({"success": False, "action": action, "error": "content exceeds TFTP_MAX_FILE_BYTES"}, indent=2)

        timeout = httpx.Timeout(60.0)
        async with httpx.AsyncClient(timeout=timeout, auth=SSH_PROXY_AUTH) as client:
            if action == "upload":
                response = await client.put(
                    f"{SSH_PROXY_URL}/tftp/file",
                    params={"filename": filename, "overwrite": overwrite},
                    content=content,
                    headers={"Content-Type": "application/octet-stream"},
                )
                response.raise_for_status()
                return json.dumps(response.json(), indent=2)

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
