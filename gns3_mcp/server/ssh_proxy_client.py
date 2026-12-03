"""Authentication for MCP requests to SSH proxy instances."""

import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx

_MAX_BOUNDED_PROXY_RESPONSE_BYTES = 8 * 1024 * 1024
SSH_PROXY_CONFIGURE_RESPONSE_MAX_BYTES = 64 * 1024
SSH_PROXY_COMMAND_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
SSH_PROXY_BUFFER_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
SSH_PROXY_JOB_STATUS_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
SSH_PROXY_DISCONNECT_RESPONSE_MAX_BYTES = 64 * 1024
SSH_PROXY_PING_RESPONSE_MAX_BYTES = 64 * 1024
SSH_PROXY_HISTORY_RESPONSE_MAX_BYTES = 8 * 1024 * 1024
SSH_PROXY_SESSION_STATUS_RESPONSE_MAX_BYTES = 64 * 1024


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in SSH proxy response")
        result[key] = value
    return result


def _reject_nonstandard_json_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant: {value}")


async def request_bounded_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
) -> tuple[int, Any]:
    """Stream one trusted proxy JSON response under an identity-byte cap."""
    if (
        method not in {"GET", "POST"}
        or type(max_bytes) is not int
        or not 1 <= max_bytes <= _MAX_BOUNDED_PROXY_RESPONSE_BYTES
    ):
        raise ValueError("Invalid bounded SSH proxy request settings")
    request_headers = {"Accept-Encoding": "identity"}
    async with client.stream(
        method,
        url,
        params=params,
        json=json_body,
        headers=request_headers,
    ) as response:
        if response.status_code != 200:
            return response.status_code, None
        encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
        if encoding not in {"", "identity"}:
            raise ValueError("SSH proxy returned a compressed bounded response")
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError as exc:
                raise ValueError("SSH proxy returned an invalid Content-Length") from exc
            if declared_length < 0 or declared_length > max_bytes:
                raise ValueError("SSH proxy response exceeded its configured byte limit")

        body = bytearray()
        async for chunk in response.aiter_bytes(
            chunk_size=min(64 * 1024, max_bytes - len(body) + 1)
        ):
            if len(body) + len(chunk) > max_bytes:
                raise ValueError("SSH proxy response exceeded its configured byte limit")
            body.extend(chunk)
    text = bytes(body).decode("utf-8", errors="strict")
    payload = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_nonstandard_json_constant,
    )
    return 200, payload


async def request_bounded_response_json(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    max_bytes: int,
    params: dict[str, Any] | None = None,
    json_body: Any = None,
    timeout: float | httpx.Timeout | None = None,
) -> tuple[int, Any | None]:
    """Stream one proxy JSON response, including bounded HTTP error bodies."""
    if (
        method not in {"GET", "POST", "DELETE"}
        or type(max_bytes) is not int
        or not 1 <= max_bytes <= _MAX_BOUNDED_PROXY_RESPONSE_BYTES
    ):
        raise ValueError("Invalid bounded SSH proxy request settings")
    request_headers = {"Accept-Encoding": "identity"}
    stream_options: dict[str, Any] = {
        "params": params,
        "json": json_body,
        "headers": request_headers,
    }
    if timeout is not None:
        stream_options["timeout"] = timeout
    async with client.stream(
        method,
        url,
        **stream_options,
    ) as response:
        status_code = response.status_code
        encoding = response.headers.get("Content-Encoding", "identity").strip().casefold()
        if encoding not in {"", "identity"}:
            return status_code, None
        content_length = response.headers.get("Content-Length")
        if content_length is not None:
            try:
                declared_length = int(content_length)
            except ValueError:
                return status_code, None
            if declared_length < 0 or declared_length > max_bytes:
                return status_code, None

        body = bytearray()
        async for chunk in response.aiter_bytes(
            chunk_size=min(64 * 1024, max_bytes - len(body) + 1)
        ):
            if len(body) + len(chunk) > max_bytes:
                return status_code, None
            body.extend(chunk)

    try:
        text = bytes(body).decode("utf-8", errors="strict")
        payload = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_nonstandard_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError, OverflowError):
        return status_code, None
    return status_code, payload


def _configured_proxy_url() -> str:
    host = os.getenv("GNS3_HOST", "localhost")
    return os.getenv("SSH_PROXY_URL", f"http://{host}:8022")


def _host_from_url(value: str) -> str:
    try:
        parsed = urlsplit(value)
        port = parsed.port  # Access validates malformed/out-of-range ports.
    except ValueError as exc:
        raise RuntimeError("SSH proxy URLs must be valid HTTP(S) origins") from exc
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or (port is not None and port == 0)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise RuntimeError("SSH proxy URLs must be HTTP(S) origins without URL credentials")
    return parsed.hostname.lower().rstrip(".")


def _allowed_hosts() -> frozenset[str]:
    hosts = {_host_from_url(_configured_proxy_url())}
    configured_hosts = os.getenv("SSH_PROXY_ALLOWED_HOSTS", "")
    for value in configured_hosts.split(","):
        candidate = value.strip()
        if not candidate:
            continue
        try:
            parsed = urlsplit(f"//{candidate}")
            port = parsed.port
        except ValueError as exc:
            raise RuntimeError("SSH_PROXY_ALLOWED_HOSTS must be a comma-separated host list") from exc
        if (
            not parsed.hostname
            or port is not None
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
        ):
            raise RuntimeError("SSH_PROXY_ALLOWED_HOSTS must be a comma-separated host list")
        hosts.add(parsed.hostname.lower().rstrip("."))
    return frozenset(hosts)


class SSHProxyAuth(httpx.Auth):
    """Attach Basic credentials only to explicitly trusted proxy hosts."""

    def __init__(self) -> None:
        self._api_key = os.getenv("SSH_PROXY_API_KEY", "")
        self._allowed_hosts = _allowed_hosts()

    def allows_url(self, value: str) -> bool:
        """Check a registry origin before returning it to routing callers."""
        try:
            host = _host_from_url(value)
        except (TypeError, RuntimeError):
            return False
        return host in self._allowed_hosts

    def auth_flow(self, request: httpx.Request):
        if (
            len(self._api_key) < 32
            or "\n" in self._api_key
            or "\r" in self._api_key
        ):
            raise RuntimeError("SSH_PROXY_API_KEY must be configured with at least 32 characters")

        if (
            request.url.scheme not in {"http", "https"}
            or request.url.host.lower().rstrip(".") not in self._allowed_hosts
            or request.url.username
            or request.url.password
        ):
            raise RuntimeError("Refusing to send SSH proxy credentials to an untrusted host")

        yield from httpx.BasicAuth("proxy", self._api_key).auth_flow(request)


SSH_PROXY_AUTH = SSHProxyAuth()


def create_ssh_proxy_client(
    *, timeout: float | httpx.Timeout = 5.0
) -> httpx.AsyncClient:
    """Build a proxy client with authentication and network routing fixed."""
    ca_bundle = os.getenv("SSH_PROXY_CA_BUNDLE", "").strip()
    verify: bool | str = True
    if ca_bundle:
        ca_path = Path(ca_bundle)
        if not ca_path.is_file():
            raise RuntimeError("SSH_PROXY_CA_BUNDLE must name a readable CA bundle file")
        verify = str(ca_path)
    return httpx.AsyncClient(
        timeout=timeout,
        auth=SSH_PROXY_AUTH,
        verify=verify,
        follow_redirects=False,
        trust_env=False,
    )
