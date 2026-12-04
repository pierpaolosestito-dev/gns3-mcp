"""
HTTP Client Tools

CRUD-style tool for making HTTP/HTTPS requests to lab devices.
Useful for checking device APIs, health endpoints, retrieving data.

**Reverse HTTP/HTTPS proxy available** at http://proxy:8022/http-proxy/
for external device web UI access without SSH tunnel.
"""

import json
import logging
import os
import re
from typing import TYPE_CHECKING, Annotated, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, StrictStr, ValidationError, model_validator
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_proxy_operation_dispatch, mark_proxy_operation_response
from ssh_proxy_client import create_ssh_proxy_client

if TYPE_CHECKING:
    from interfaces import IAppContext

logger = logging.getLogger(__name__)

MAX_HTTP_CLIENT_HEADER_COUNT = 64
MAX_HTTP_CLIENT_HEADER_BYTES = 32 * 1024
MAX_HTTP_CLIENT_HEADER_NAME_CHARS = 128
MAX_HTTP_CLIENT_HEADER_VALUE_CHARS = 4096
_HTTP_HEADER_TOKEN = re.compile(r"[!#$%&'*+\-.^_|~0-9A-Za-z]+\Z")


class HTTPClientHeaders(BaseModel):
    """Open-key strict header map; proxy policy remains authoritative at dispatch."""

    __pydantic_extra__: dict[
        Annotated[
            StrictStr,
            Field(min_length=1, max_length=MAX_HTTP_CLIENT_HEADER_NAME_CHARS),
        ],
        Annotated[StrictStr, Field(max_length=MAX_HTTP_CLIENT_HEADER_VALUE_CHARS)],
    ] = Field(init=False, max_length=MAX_HTTP_CLIENT_HEADER_COUNT)

    model_config = ConfigDict(
        extra="allow",
        strict=True,
        frozen=True,
        hide_input_in_errors=True,
    )

    @model_validator(mode="before")
    @classmethod
    def validate_bounded_headers(cls, value: object) -> object:
        if type(value) is not dict or len(value) > MAX_HTTP_CLIENT_HEADER_COUNT:
            raise ValueError("headers must be a bounded text-to-text object")
        total_bytes = 0
        for name, header_value in value.items():
            if (
                type(name) is not str
                or len(name) > MAX_HTTP_CLIENT_HEADER_NAME_CHARS
                or _HTTP_HEADER_TOKEN.fullmatch(name) is None
                or type(header_value) is not str
                or len(header_value) > MAX_HTTP_CLIENT_HEADER_VALUE_CHARS
            ):
                raise ValueError("headers must contain bounded HTTP token names and text values")
            try:
                total_bytes += len(name.encode("utf-8")) + len(header_value.encode("utf-8"))
            except UnicodeEncodeError:
                raise ValueError("headers must contain valid UTF-8 text") from None
            if total_bytes > MAX_HTTP_CLIENT_HEADER_BYTES:
                raise ValueError("headers exceed the maximum proxy byte limit")
        return value


def normalize_http_client_headers(value: object | None) -> dict[str, str] | None:
    """Validate caller headers without exposing header values in errors."""
    if value is None:
        return None
    try:
        parsed = HTTPClientHeaders.model_validate(value, strict=True)
    except ValidationError:
        raise ValueError("headers do not match the supported HTTP schema") from None
    return parsed.model_dump(mode="json")

# SSH Proxy API URL (defaults to GNS3 host IP)
_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")


async def http_client_impl(
    app: "IAppContext",
    action: Literal["get", "status"],
    url: str,
    timeout: int = 10,
    verify_ssl: bool = True,
    headers: dict | None = None,
) -> str:
    """
    HTTP client implementation

    Args:
        app: Application context
        action: HTTP action to perform (get, status)
        url: Target URL (http:// or https://)
        timeout: Request timeout in seconds
        verify_ssl: Verify SSL certificates
        headers: Optional custom headers

    Returns:
        JSON response from SSH proxy HTTP client endpoint
    """
    # GET semantics are not guaranteed to be read-only by a target service.
    # The proxy enforces the destination allowlist; read-only mode still denies it.
    try:
        ensure_mutations_allowed("HTTP request to a caller-selected target")
    except MutationPolicyError:
        return json.dumps(
            {
                "success": False,
                "action": action,
                "error": "Blocked by mutation policy",
            },
            indent=2,
        )

    try:
        # Prepare request
        request_data = {"action": action, "url": url, "timeout": timeout, "verify_ssl": verify_ssl}

        if headers:
            request_data["headers"] = headers

        # Make request to SSH proxy
        async with create_ssh_proxy_client(timeout=30.0) as client:
            mark_proxy_operation_dispatch("http_client", action)
            response = await client.post(f"{SSH_PROXY_URL}/http-client", json=request_data)
            mark_proxy_operation_response("http_client", action, response.status_code)
            response.raise_for_status()
            return json.dumps(response.json(), indent=2)

    except httpx.HTTPStatusError as e:
        logger.warning("[HTTP-CLIENT] Proxy rejected request with HTTP %s", e.response.status_code)
        return json.dumps(
            {
                "success": False,
                "action": action,
                "error": f"HTTP proxy rejected the request (HTTP {e.response.status_code})",
            },
            indent=2,
        )

    except Exception as e:
        logger.warning("[HTTP-CLIENT] Proxy call failed (%s)", type(e).__name__)
        return json.dumps(
            {"success": False, "action": action, "error": "HTTP proxy request failed"},
            indent=2,
        )
