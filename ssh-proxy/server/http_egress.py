"""Fail-closed destination policy shared by proxy HTTP egress handlers."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from urllib.parse import urlsplit


class HTTPEgressDenied(ValueError):
    """A request does not satisfy the configured HTTP egress policy."""


class HTTPRequestLimitError(ValueError):
    """A request exceeds a configured input limit."""


# Keep relay payloads/queues below the 512 MiB proxy container limit, leaving room
# for Python, SSH retention, TFTP metadata, and other per-connection state.
HTTP_PROXY_HTTP_PAYLOAD_BUDGET_BYTES = 160 * 1024 * 1024
HTTP_PROXY_WEBSOCKET_QUEUE_BUDGET_BYTES = 128 * 1024 * 1024


@dataclass(frozen=True)
class ValidatedTarget:
    scheme: str
    address: ipaddress.IPv4Address | ipaddress.IPv6Address
    port: int


def _read_bounded_int(name: str, default: int, maximum: int) -> int:
    raw = os.getenv(name, str(default))
    if not raw.isascii() or not raw.isdigit():
        raise RuntimeError(f"{name} must be a positive decimal integer")
    value = int(raw, 10)
    if value < 1 or value > maximum:
        raise RuntimeError(f"{name} is outside its supported range")
    return value


def _parse_ports(name: str, default: str) -> frozenset[int]:
    raw = os.getenv(name, default).strip()
    if not raw:
        return frozenset()
    parts = [part.strip() for part in raw.split(",")]
    if len(parts) > 64 or any(not part.isascii() or not part.isdigit() for part in parts):
        raise RuntimeError(f"{name} must be a comma-separated list of ports")
    ports = [int(part, 10) for part in parts]
    if any(port < 1 or port > 65535 for port in ports) or len(set(ports)) != len(ports):
        raise RuntimeError(f"{name} contains an invalid or duplicate port")
    return frozenset(ports)


def _parse_networks(raw: str) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    value = raw.strip()
    if not value:
        return ()
    parts = [part.strip() for part in value.split(",")]
    if len(parts) > 128 or any(not part for part in parts):
        raise RuntimeError("HTTP_EGRESS_ALLOWED_CIDRS must be a comma-separated CIDR list")
    networks = []
    for part in parts:
        try:
            networks.append(ipaddress.ip_network(part, strict=False))
        except ValueError as exc:
            raise RuntimeError("HTTP_EGRESS_ALLOWED_CIDRS contains an invalid CIDR") from exc
    return tuple(networks)


@dataclass(frozen=True)
class HTTPEgressPolicy:
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    http_ports: frozenset[int]
    https_ports: frozenset[int]
    max_timeout_seconds: int
    max_client_response_bytes: int
    max_request_headers: int
    max_request_header_bytes: int
    max_response_header_bytes: int
    max_proxy_request_bytes: int
    max_proxy_response_bytes: int
    max_websocket_message_bytes: int
    max_websocket_seconds: int
    max_active_http_requests: int
    max_active_websockets: int

    @classmethod
    def from_environment(cls) -> "HTTPEgressPolicy":
        http_ports = _parse_ports("HTTP_EGRESS_HTTP_PORTS", "80")
        https_ports = _parse_ports("HTTP_EGRESS_HTTPS_PORTS", "443")
        if http_ports & https_ports:
            raise RuntimeError("HTTP_EGRESS_HTTP_PORTS and HTTP_EGRESS_HTTPS_PORTS must not overlap")
        max_proxy_request_bytes = _read_bounded_int(
            "HTTP_EGRESS_MAX_PROXY_REQUEST_BYTES", 1048576, 16777216
        )
        max_proxy_response_bytes = _read_bounded_int(
            "HTTP_EGRESS_MAX_PROXY_RESPONSE_BYTES", 16777216, 67108864
        )
        max_websocket_message_bytes = _read_bounded_int(
            "HTTP_EGRESS_MAX_WEBSOCKET_MESSAGE_BYTES", 262144, 1048576
        )
        max_active_http_requests = _read_bounded_int(
            "HTTP_PROXY_MAX_ACTIVE_REQUESTS", 4, 128
        )
        max_active_websockets = _read_bounded_int(
            "HTTP_PROXY_MAX_ACTIVE_WEBSOCKETS", 16, 64
        )
        http_payload_per_request = max(
            2 * max_proxy_request_bytes,
            max_proxy_request_bytes + 2 * max_proxy_response_bytes,
        )
        http_payload_budget = max_active_http_requests * http_payload_per_request
        websocket_queue_budget = max_active_websockets * (
            5 * 1048576 + 5 * max_websocket_message_bytes
        )
        if http_payload_budget > HTTP_PROXY_HTTP_PAYLOAD_BUDGET_BYTES:
            raise RuntimeError(
                "HTTP relay concurrency and body limits exceed the aggregate payload budget"
            )
        if websocket_queue_budget > HTTP_PROXY_WEBSOCKET_QUEUE_BUDGET_BYTES:
            raise RuntimeError(
                "WebSocket concurrency and message limits exceed the aggregate queue budget"
            )
        return cls(
            networks=_parse_networks(os.getenv("HTTP_EGRESS_ALLOWED_CIDRS", "")),
            http_ports=http_ports,
            https_ports=https_ports,
            max_timeout_seconds=_read_bounded_int("HTTP_EGRESS_MAX_TIMEOUT_SECONDS", 30, 120),
            max_client_response_bytes=_read_bounded_int(
                "HTTP_EGRESS_MAX_CLIENT_RESPONSE_BYTES", 262144, 4194304
            ),
            max_request_headers=_read_bounded_int("HTTP_EGRESS_MAX_REQUEST_HEADERS", 32, 64),
            max_request_header_bytes=_read_bounded_int(
                "HTTP_EGRESS_MAX_REQUEST_HEADER_BYTES", 8192, 32768
            ),
            max_response_header_bytes=_read_bounded_int(
                "HTTP_EGRESS_MAX_RESPONSE_HEADER_BYTES", 8192, 32768
            ),
            max_proxy_request_bytes=max_proxy_request_bytes,
            max_proxy_response_bytes=max_proxy_response_bytes,
            max_websocket_message_bytes=max_websocket_message_bytes,
            max_websocket_seconds=_read_bounded_int(
                "HTTP_EGRESS_MAX_WEBSOCKET_SECONDS", 3600, 86400
            ),
            max_active_http_requests=max_active_http_requests,
            max_active_websockets=max_active_websockets,
        )

    def _address_allowed(self, address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        if isinstance(address, ipaddress.IPv6Address) and (
            address.ipv4_mapped is not None or address.scope_id is not None
        ):
            return False
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
            or address.is_reserved
        ):
            return False
        return any(address.version == network.version and address in network for network in self.networks)

    def validate_url(self, url: str) -> ValidatedTarget:
        if not isinstance(url, str) or not url or len(url) > 4096:
            raise HTTPEgressDenied("Invalid target URL")
        if any(ord(char) <= 0x20 or ord(char) == 0x7F for char in url) or "\\" in url:
            raise HTTPEgressDenied("Invalid target URL")
        try:
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            if scheme not in {"http", "https"} or not parsed.netloc or parsed.fragment:
                raise HTTPEgressDenied("Invalid target URL")
            if parsed.username is not None or parsed.password is not None:
                raise HTTPEgressDenied("Invalid target URL")
            host = parsed.hostname
            if not host or "%" in host:
                raise HTTPEgressDenied("Invalid target URL")
            address = ipaddress.ip_address(host)
            explicit_port = parsed.port
            port = explicit_port if explicit_port is not None else (443 if scheme == "https" else 80)
        except (ValueError, UnicodeError) as exc:
            raise HTTPEgressDenied("Target must use an allowed literal IP address") from exc

        return self.validate_target(scheme, address, port)

    def scheme_for_port(self, port: int) -> str:
        if port in self.http_ports:
            return "http"
        if port in self.https_ports:
            return "https"
        raise HTTPEgressDenied("Target port is outside the configured HTTP egress policy")

    def validate_target(
        self,
        scheme: str,
        address: str | ipaddress.IPv4Address | ipaddress.IPv6Address,
        port: int,
    ) -> ValidatedTarget:
        try:
            parsed_address = address if isinstance(
                address, (ipaddress.IPv4Address, ipaddress.IPv6Address)
            ) else ipaddress.ip_address(address)
        except ValueError as exc:
            raise HTTPEgressDenied("Target must use a literal IP address") from exc
        if scheme not in {"http", "https"} or not isinstance(port, int) or port < 1 or port > 65535:
            raise HTTPEgressDenied("Invalid HTTP target")
        allowed_ports = self.https_ports if scheme == "https" else self.http_ports
        if port not in allowed_ports or not self._address_allowed(parsed_address):
            raise HTTPEgressDenied("Target is outside the configured HTTP egress policy")
        return ValidatedTarget(scheme=scheme, address=parsed_address, port=port)

    def validate_headers(self, headers: object) -> dict[str, str]:
        if headers is None:
            return {}
        if not isinstance(headers, dict) or len(headers) > self.max_request_headers:
            raise HTTPRequestLimitError("Request headers exceed the configured limit")

        forbidden = {
            "connection",
            "content-length",
            "host",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        }
        token = re.compile(r"[!#$%&'*+\-.^_|~0-9A-Za-z]+\Z")
        result: dict[str, str] = {}
        total_bytes = 0
        for name, value in headers.items():
            if not isinstance(name, str) or not isinstance(value, str):
                raise HTTPEgressDenied("Request headers must contain text names and values")
            if len(name) > 128 or not token.fullmatch(name) or name.lower() in forbidden:
                raise HTTPEgressDenied("A request header is not allowed")
            if len(value) > 4096 or any(
                (ord(char) < 0x20 and char != "\t") or ord(char) == 0x7F
                for char in value
            ):
                raise HTTPEgressDenied("A request header is not allowed")
            total_bytes += len(name.encode("utf-8")) + len(value.encode("utf-8"))
            if total_bytes > self.max_request_header_bytes:
                raise HTTPRequestLimitError("Request headers exceed the configured limit")
            result[name] = value
        return result


HTTP_EGRESS_POLICY = HTTPEgressPolicy.from_environment()
