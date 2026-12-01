"""Validated controller transport settings shared by proxy services."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
from dataclasses import dataclass, field


logger = logging.getLogger("gns3_proxy_controller")
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_CONTROLLER_API_KEY_PATTERN = re.compile(
    r"^gns3_[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}_[0-9a-f]{64}$"
)


@dataclass(frozen=True)
class ControllerSettings:
    """Controller origin and authentication, with secrets excluded from repr."""

    host: str
    port: int
    scheme: str
    verify_tls: bool
    username: str = field(repr=False)
    password: str = field(repr=False)
    api_key: str = field(default="", repr=False)

    @property
    def base_url(self) -> str:
        authority_host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{authority_host}:{self.port}"


def _boolean_env(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    value = raw.strip().lower()
    if value == "true":
        return True
    if value == "false":
        return False
    raise RuntimeError(f"{name} must be true or false")


def _controller_host() -> str:
    host = os.getenv("CONTROLLER_HOST", "localhost").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if (
        not host
        or "%" in host
        or any(ch.isspace() or ord(ch) < 0x21 for ch in host)
        or any(ch in host for ch in "/?#@")
    ):
        raise RuntimeError("Controller host configuration is invalid")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii").lower().rstrip(".")
    except UnicodeError:
        raise RuntimeError("Controller host configuration is invalid") from None
    if not ascii_host or len(ascii_host) > 253:
        raise RuntimeError("Controller host configuration is invalid")
    if any(not _HOST_LABEL_RE.fullmatch(label) for label in ascii_host.split(".")):
        raise RuntimeError("Controller host configuration is invalid")
    return ascii_host


def load_controller_settings() -> ControllerSettings:
    """Load strict, fail-closed transport settings from the process environment."""

    scheme = os.getenv("CONTROLLER_SCHEME", "https").strip().lower()
    if scheme not in {"http", "https"}:
        raise RuntimeError("CONTROLLER_SCHEME must be http or https")

    allow_http = _boolean_env("CONTROLLER_ALLOW_HTTP", False)
    if scheme == "http" and not allow_http:
        raise RuntimeError("HTTP controller transport requires CONTROLLER_ALLOW_HTTP=true")

    verify_tls = _boolean_env("CONTROLLER_VERIFY_SSL", True)
    if scheme == "https" and not verify_tls:
        logger.warning(
            "CONTROLLER_VERIFY_SSL=false: controller TLS certificates will not be verified"
        )
    if scheme == "http":
        logger.warning(
            "HTTP controller transport is enabled; credentials and tokens are not encrypted in transit"
        )

    host = _controller_host()
    raw_port = os.getenv("CONTROLLER_PORT", "").strip()
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            raise RuntimeError("Controller port configuration is invalid") from None
    else:
        port = 443 if scheme == "https" else 80
    if not 1 <= port <= 65535:
        raise RuntimeError("Controller port configuration is invalid")

    username = os.getenv("CONTROLLER_USERNAME", "admin")
    password = os.getenv("CONTROLLER_PASSWORD", "")
    api_key = os.getenv("CONTROLLER_API_KEY", "")
    if bool(password) == bool(api_key):
        raise RuntimeError(
            "Configure exactly one of CONTROLLER_PASSWORD or CONTROLLER_API_KEY"
        )
    if api_key and _CONTROLLER_API_KEY_PATTERN.fullmatch(api_key) is None:
        raise RuntimeError("Controller API key has an invalid format")

    return ControllerSettings(
        host=host,
        port=port,
        scheme=scheme,
        verify_tls=verify_tls,
        username=username,
        password=password,
        api_key=api_key,
    )
