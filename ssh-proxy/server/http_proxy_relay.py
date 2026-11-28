"""Bounded HTTP and WebSocket relay for explicitly allowed lab devices."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import ssl
import threading
from contextlib import suppress
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlsplit, urlunsplit

import httpx
from fastapi import Request, WebSocket, WebSocketDisconnect
from fastapi.responses import JSONResponse, Response
from websockets.asyncio.client import connect as websocket_connect

from .http_egress import (
    HTTP_EGRESS_POLICY,
    HTTPEgressDenied,
    HTTPRequestLimitError,
    HTTPEgressPolicy,
    ValidatedTarget,
)

logger = logging.getLogger(__name__)

HTTP_PROXY_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_HOP_BY_HOP_HEADERS = {
    "connection",
    "content-length",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}
_RESPONSE_HEADERS = {
    "accept-ranges",
    "cache-control",
    "content-encoding",
    "content-language",
    "content-length",
    "content-range",
    "content-type",
    "date",
    "etag",
    "expires",
    "last-modified",
    "pragma",
    "retry-after",
    "vary",
}
_HTTP_TOKEN = re.compile(r"[!#$%&'*+\-.^_|~0-9A-Za-z]+\Z")


class _RelayAdmission:
    """Process-wide non-blocking quotas for active HTTP and WebSocket relays."""

    def __init__(self, max_http_requests: int, max_websockets: int) -> None:
        self._lock = threading.Lock()
        self._limits = {"http": max_http_requests, "websocket": max_websockets}
        self._active = {"http": 0, "websocket": 0}

    def acquire(self, kind: str) -> "_RelayLease | None":
        with self._lock:
            if self._active[kind] >= self._limits[kind]:
                return None
            self._active[kind] += 1
        return _RelayLease(self, kind)

    def _release(self, kind: str) -> None:
        with self._lock:
            self._active[kind] -= 1


class _RelayLease:
    """Idempotent slot token, released after the full downstream lifecycle."""

    def __init__(self, admission: _RelayAdmission, kind: str) -> None:
        self._admission = admission
        self._kind = kind
        self._released = False
        self._lock = threading.Lock()

    def release(self) -> None:
        with self._lock:
            if self._released:
                return
            self._released = True
        self._admission._release(self._kind)


class _AdmissionBoundResponse(Response):
    """Keep a relay slot until Starlette has sent or abandoned the response."""

    def __init__(self, response: Response, lease: _RelayLease) -> None:
        self._inner_response = response
        self._lease = lease
        self.status_code = response.status_code
        self.media_type = response.media_type
        self.raw_headers = response.raw_headers
        self.body = response.body
        self.background = response.background

    async def __call__(self, scope, receive, send) -> None:
        try:
            await self._inner_response(scope, receive, send)
            if self.background is not None and self.background is not self._inner_response.background:
                await self.background()
        finally:
            self._lease.release()


HTTP_PROXY_ADMISSION = _RelayAdmission(
    HTTP_EGRESS_POLICY.max_active_http_requests,
    HTTP_EGRESS_POLICY.max_active_websockets,
)


def _parse_target(host_port: str, policy: HTTPEgressPolicy) -> tuple[ValidatedTarget, str]:
    if not isinstance(host_port, str) or len(host_port) > 64:
        raise HTTPEgressDenied("Invalid target")
    if host_port.startswith("["):
        closing = host_port.find("]")
        if closing <= 1 or host_port[closing + 1:closing + 2] != ":":
            raise HTTPEgressDenied("Invalid target")
        host = host_port[1:closing]
        raw_port = host_port[closing + 2:]
    else:
        if host_port.count(":") != 1:
            raise HTTPEgressDenied("Invalid target")
        host, raw_port = host_port.rsplit(":", 1)
    if not raw_port or len(raw_port) > 5 or not raw_port.isascii() or not raw_port.isdigit():
        raise HTTPEgressDenied("Invalid target")
    port = int(raw_port, 10)
    scheme = policy.scheme_for_port(port)
    target = policy.validate_target(scheme, host, port)
    if isinstance(target.address, ipaddress.IPv6Address):
        authority_host = f"[{target.address.compressed}]"
    else:
        authority_host = str(target.address)
    return target, f"{authority_host}:{port}"


def _target_url(request: Request | WebSocket, host_port: str, target: ValidatedTarget, authority: str) -> str:
    prefix = f"/http-proxy/{host_port}".encode("ascii", errors="strict")
    raw_path = request.scope.get("raw_path")
    if not isinstance(raw_path, bytes) or not raw_path.startswith(prefix):
        raise HTTPEgressDenied("Invalid target path")
    suffix = raw_path[len(prefix):]
    if suffix and not suffix.startswith(b"/"):
        raise HTTPEgressDenied("Invalid target path")
    if not suffix:
        suffix = b"/"
    try:
        path = suffix.decode("ascii")
        query = request.scope.get("query_string", b"").decode("ascii")
    except (UnicodeDecodeError, AttributeError) as exc:
        raise HTTPEgressDenied("Invalid target path") from exc
    if not path.startswith("/") or "\\" in path:
        raise HTTPEgressDenied("Invalid target path")
    query_suffix = f"?{query}" if query else ""
    return f"{target.scheme}://{authority}{path}{query_suffix}"


def _forward_request_headers(headers, policy: HTTPEgressPolicy, *, websocket: bool = False) -> dict[str, str]:
    filtered: dict[str, str] = {}
    connection_tokens = {
        token.strip().lower()
        for value in headers.getlist("connection")
        for token in value.split(",")
        if token.strip()
    } if hasattr(headers, "getlist") else set()
    for name, value in headers.items():
        lowered = name.lower()
        if (
            lowered in _HOP_BY_HOP_HEADERS
            or lowered in connection_tokens
            or lowered in {"authorization", "host", "forwarded"}
            or lowered.startswith("proxy-")
            or lowered.startswith("x-forwarded-")
            or lowered.startswith("sec-websocket-")
        ):
            continue
        if websocket and lowered not in {"cookie", "origin", "referer", "user-agent"}:
            continue
        filtered[name] = value
    return policy.validate_headers(filtered)


async def _read_limited_body(request: Request, limit: int) -> bytes:
    content_length = request.headers.get("content-length")
    if content_length:
        if not content_length.isascii() or not content_length.isdigit():
            raise HTTPEgressDenied("Invalid request body")
        if int(content_length, 10) > limit:
            raise HTTPRequestLimitError("Request body exceeds the configured limit")
    chunks = bytearray()
    async for chunk in request.stream():
        if len(chunk) > limit - len(chunks):
            raise HTTPRequestLimitError("Request body exceeds the configured limit")
        chunks.extend(chunk)
    return bytes(chunks)


def _scope_cookie(value: str, prefix: str) -> str | None:
    cookie = SimpleCookie()
    try:
        cookie.load(value)
    except Exception:
        return None
    if len(cookie) != 1:
        return None
    name, morsel = next(iter(cookie.items()))
    if name.startswith("__Host-"):
        return None
    morsel["domain"] = ""
    path = morsel["path"]
    if not path or not path.startswith("/"):
        morsel["path"] = f"{prefix}/"
    elif path == prefix or path.startswith(f"{prefix}/"):
        morsel["path"] = path
    else:
        morsel["path"] = f"{prefix}{path}"
    return morsel.OutputString()


def _rewrite_location(
    value: str,
    current_url: str,
    target: ValidatedTarget,
    prefix: str,
) -> str | None:
    try:
        parsed = urlsplit(urljoin(current_url, value))
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return None
        redirected_address = ipaddress.ip_address(parsed.hostname)
        redirected_port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except (ValueError, UnicodeError):
        return None
    if (
        redirected_address != target.address
        or redirected_port != target.port
        or parsed.scheme.lower() != target.scheme
        or parsed.username is not None
        or parsed.password is not None
    ):
        return None
    path = f"{prefix}{parsed.path or '/'}"
    return urlunsplit(("", "", path, parsed.query, parsed.fragment))


def _response_headers(response: httpx.Response, target: ValidatedTarget, authority: str, prefix: str, policy: HTTPEgressPolicy) -> tuple[dict[str, str], list[str]]:
    total_bytes = sum(len(name.encode("utf-8")) + len(value.encode("utf-8")) for name, value in response.headers.multi_items())
    if total_bytes > policy.max_response_header_bytes:
        raise HTTPRequestLimitError("Upstream response headers exceed the configured limit")

    output: dict[str, str] = {}
    cookies: list[str] = []
    output_bytes = 0
    connection_tokens = {
        token.strip().lower()
        for value in response.headers.get_list("connection")
        for token in value.split(",")
        if token.strip()
    }
    for name, value in response.headers.multi_items():
        lowered = name.lower()
        if lowered in connection_tokens:
            continue
        if lowered == "set-cookie":
            rewritten = _scope_cookie(value, prefix)
            if rewritten is not None:
                cookies.append(rewritten)
            continue
        if lowered == "location":
            rewritten = _rewrite_location(value, str(response.url), target, prefix)
            if rewritten is not None:
                output[name] = rewritten
            continue
        if lowered not in _RESPONSE_HEADERS:
            continue
        field_bytes = len(name.encode("utf-8")) + len(value.encode("utf-8"))
        if output_bytes + field_bytes > policy.max_response_header_bytes:
            break
        output[name] = value
        output_bytes += field_bytes
    return output, cookies


async def relay_http_request(
    request: Request,
    host_port: str,
    policy: HTTPEgressPolicy = HTTP_EGRESS_POLICY,
) -> Response:
    try:
        target, authority = _parse_target(host_port, policy)
        upstream_url = _target_url(request, host_port, target, authority)
        headers = _forward_request_headers(request.headers, policy)
    except HTTPEgressDenied:
        return JSONResponse(status_code=403, content={"detail": "HTTP target or request is not allowed"})
    except HTTPRequestLimitError:
        return JSONResponse(status_code=413, content={"detail": "HTTP request exceeds a configured limit"})

    lease = HTTP_PROXY_ADMISSION.acquire("http")
    if lease is None:
        return JSONResponse(
            status_code=429,
            content={"error": "HTTP_RELAY_LIMIT", "detail": "HTTP relay capacity is temporarily full"},
        )

    try:
        response = await _relay_http_request_admitted(
            request, host_port, target, authority, upstream_url, headers, policy
        )
        return _AdmissionBoundResponse(response, lease)
    except BaseException:
        lease.release()
        raise


async def _relay_http_request_admitted(
    request: Request,
    host_port: str,
    target: ValidatedTarget,
    authority: str,
    upstream_url: str,
    headers: dict[str, str],
    policy: HTTPEgressPolicy,
) -> Response:
    try:
        body = await _read_limited_body(request, policy.max_proxy_request_bytes)
    except HTTPEgressDenied:
        return JSONResponse(status_code=403, content={"detail": "HTTP target or request is not allowed"})
    except HTTPRequestLimitError:
        return JSONResponse(status_code=413, content={"detail": "HTTP request exceeds a configured limit"})

    prefix = f"/http-proxy/{host_port}"
    response_limit = policy.max_proxy_response_bytes
    try:
        timeout = httpx.Timeout(policy.max_timeout_seconds)
        limits = httpx.Limits(max_connections=1, max_keepalive_connections=0)
        async with asyncio.timeout(policy.max_timeout_seconds):
            async with httpx.AsyncClient(
                verify=True,
                timeout=timeout,
                follow_redirects=False,
                trust_env=False,
                limits=limits,
            ) as client:
                async with client.stream(
                    request.method,
                    upstream_url,
                    headers=headers,
                    content=body,
                ) as upstream:
                    try:
                        output_headers, cookies = _response_headers(
                            upstream, target, authority, prefix, policy
                        )
                    except HTTPRequestLimitError:
                        return JSONResponse(
                            status_code=502,
                            content={"detail": "Upstream response headers exceed the configured limit"},
                        )
                    content_length = upstream.headers.get("content-length")
                    read_body = request.method != "HEAD" and upstream.status_code not in {204, 304}
                    if (
                        read_body
                        and content_length
                        and content_length.isascii()
                        and content_length.isdigit()
                    ):
                        if int(content_length, 10) > response_limit:
                            return JSONResponse(
                                status_code=502,
                                content={"detail": "Upstream response exceeds the configured limit"},
                            )
                    chunks: list[bytes] = []
                    total = 0
                    if read_body:
                        async for chunk in upstream.aiter_raw():
                            if len(chunk) > response_limit - total:
                                return JSONResponse(
                                    status_code=502,
                                    content={"detail": "Upstream response exceeds the configured limit"},
                                )
                            total += len(chunk)
                            chunks.append(chunk)
                    result = Response(
                        content=b"".join(chunks),
                        status_code=upstream.status_code,
                        headers=output_headers,
                    )
                    for cookie in cookies:
                        result.raw_headers.append((b"set-cookie", cookie.encode("latin-1", errors="replace")))
                    return result
    except (httpx.TimeoutException, TimeoutError):
        logger.warning("[HTTP-PROXY] Upstream request exceeded its timeout")
        return JSONResponse(status_code=504, content={"detail": "HTTP target timed out"})
    except httpx.RequestError as exc:
        logger.warning("[HTTP-PROXY] Upstream request failed (%s)", type(exc).__name__)
        return JSONResponse(status_code=502, content={"detail": "HTTP target request failed"})
    except Exception as exc:
        logger.error("[HTTP-PROXY] Relay failed (%s)", type(exc).__name__)
        return JSONResponse(status_code=502, content={"detail": "HTTP proxy relay failed"})


def _origin_matches_proxy(websocket: WebSocket) -> bool:
    origin = websocket.headers.get("origin")
    if not origin:
        return True
    try:
        parsed = urlsplit(origin)
        origin_host = parsed.netloc.casefold()
        proxy_host = websocket.headers.get("host", "").casefold()
    except ValueError:
        return False
    return (
        parsed.scheme in {"http", "https"}
        and not parsed.username
        and not parsed.password
        and not parsed.path
        and not parsed.query
        and not parsed.fragment
        and bool(proxy_host)
        and origin_host == proxy_host
    )


async def relay_websocket(
    websocket: WebSocket,
    host_port: str,
    policy: HTTPEgressPolicy = HTTP_EGRESS_POLICY,
) -> None:
    from .main import _has_valid_proxy_credentials

    if not _has_valid_proxy_credentials(websocket) or not _origin_matches_proxy(websocket):
        await websocket.close(code=1008)
        return
    try:
        target, authority = _parse_target(host_port, policy)
        upstream_http_url = _target_url(websocket, host_port, target, authority)
        parsed_url = urlsplit(upstream_http_url)
        ws_scheme = "wss" if target.scheme == "https" else "ws"
        upstream_url = urlunsplit((ws_scheme, parsed_url.netloc, parsed_url.path, parsed_url.query, ""))
        headers = _forward_request_headers(websocket.headers, policy, websocket=True)
        raw_subprotocols = websocket.headers.get("sec-websocket-protocol", "")
        if len(raw_subprotocols.encode("utf-8")) > policy.max_request_header_bytes:
            await websocket.close(code=1008)
            return
        subprotocols = [part.strip() for part in raw_subprotocols.split(",") if part.strip()]
        if (
            len(subprotocols) > 16
            or any(len(item) > 256 or not _HTTP_TOKEN.fullmatch(item) for item in subprotocols)
        ):
            await websocket.close(code=1008)
            return
    except (HTTPEgressDenied, HTTPRequestLimitError):
        await websocket.close(code=1008)
        return

    lease = HTTP_PROXY_ADMISSION.acquire("websocket")
    if lease is None:
        await websocket.accept()
        await websocket.close(code=1013, reason="WebSocket relay capacity is temporarily full")
        return

    accepted = False
    try:
        ssl_context = ssl.create_default_context() if ws_scheme == "wss" else None
        async with asyncio.timeout(policy.max_websocket_seconds):
            async with websocket_connect(
                upstream_url,
                additional_headers=headers,
                subprotocols=subprotocols or None,
                proxy=None,
                ssl=ssl_context,
                open_timeout=min(policy.max_timeout_seconds, 10),
                ping_interval=20,
                ping_timeout=20,
                close_timeout=5,
                max_size=policy.max_websocket_message_bytes,
                max_queue=4,
                compression=None,
            ) as upstream:
                await websocket.accept(subprotocol=upstream.subprotocol)
                accepted = True

                async def client_to_upstream() -> None:
                    while True:
                        message = await websocket.receive()
                        if message["type"] == "websocket.disconnect":
                            await upstream.close(code=message.get("code", 1000), reason="")
                            return
                        text = message.get("text")
                        data = message.get("bytes")
                        size = len(text.encode("utf-8")) if text is not None else len(data or b"")
                        if size > policy.max_websocket_message_bytes:
                            await websocket.close(code=1009)
                            return
                        await upstream.send(text if text is not None else data or b"")

                async def upstream_to_client() -> None:
                    async for message in upstream:
                        size = len(message.encode("utf-8")) if isinstance(message, str) else len(message)
                        if size > policy.max_websocket_message_bytes:
                            await websocket.close(code=1009)
                            return
                        if isinstance(message, str):
                            await websocket.send_text(message)
                        else:
                            await websocket.send_bytes(message)

                tasks = {
                    asyncio.create_task(client_to_upstream()),
                    asyncio.create_task(upstream_to_client()),
                }
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                for task in pending:
                    with suppress(asyncio.CancelledError):
                        await task
                for task in done:
                    task.result()
                close_code = upstream.close_code
                if close_code is None or close_code in {1005, 1006, 1015}:
                    close_code = 1000
                with suppress(Exception):
                    await websocket.close(code=close_code)
    except (TimeoutError, asyncio.TimeoutError):
        logger.warning("[HTTP-PROXY] WebSocket relay exceeded its duration limit")
        with suppress(Exception):
            await websocket.close(code=1001 if accepted else 1008)
    except Exception as exc:
        logger.warning("[HTTP-PROXY] WebSocket relay failed (%s)", type(exc).__name__)
        with suppress(Exception):
            await websocket.close(code=1011 if accepted else 1008)
    finally:
        lease.release()
