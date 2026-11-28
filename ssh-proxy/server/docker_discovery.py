"""Read a static registry and the isolated helper's bounded proxy snapshot.

The public API process never opens Docker Engine. Static configuration is the
preferred source; optional automatic discovery is provided by the separate
``discovery_helper`` worker and a read-only shared-volume snapshot.
"""

import ipaddress
import json
import logging
import math
import os
import re
import stat
import time
import uuid
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger(__name__)

MAX_STATIC_REGISTRY_BYTES = 64 * 1024
MAX_STATIC_PROXY_ENTRIES = 64
HELPER_SNAPSHOT_PATH = "/run/gns3-proxy-discovery/proxies.json"
MAX_HELPER_SNAPSHOT_BYTES = 64 * 1024
MAX_HELPER_SNAPSHOT_AGE_SECONDS = 180
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_CONTAINER_ID_RE = re.compile(r"^[0-9a-fA-F]{12,64}$")
_ALLOWED_IMAGE_REPOSITORIES = {
    "chistokhinsv/gns3-ssh-proxy",
    "docker.io/chistokhinsv/gns3-ssh-proxy",
}


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate key in proxy registry")
        result[key] = value
    return result


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    normalized = raw.strip().lower()
    if normalized == "true":
        return True
    if normalized == "false":
        return False
    raise RuntimeError(f"{name} must be true or false")


def _validate_registry_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or len(value) != 36:
        raise ValueError(f"Static proxy registry {field} must be a UUID")
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        raise ValueError(f"Static proxy registry {field} must be a UUID") from None
    canonical = str(parsed)
    if value.lower() != canonical:
        raise ValueError(f"Static proxy registry {field} must be a canonical UUID")
    return canonical


def _validate_registry_host(host: str) -> str:
    if not host or len(host) > 253 or any(ch.isspace() or ord(ch) < 0x21 for ch in host):
        raise ValueError("Static proxy registry URL host is invalid")
    if "%" in host:
        raise ValueError("Static proxy registry URL host zone identifiers are not allowed")
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError:
        raise ValueError("Static proxy registry URL host is invalid") from None
    if ascii_host.lower() == "localhost":
        return "localhost"
    labels = ascii_host.rstrip(".").split(".")
    if not labels or any(not _HOST_LABEL_RE.fullmatch(label) for label in labels):
        raise ValueError("Static proxy registry URL host is invalid")
    return ascii_host.lower().rstrip(".")


def _proxy_from_static_entry(entry: Any) -> "ProxyInfo":
    required = {"proxy_id", "hostname", "project_id", "url"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError(
            "Each static proxy entry must contain only proxy_id, hostname, project_id, and url"
        )

    proxy_id = _validate_registry_uuid(entry["proxy_id"], "proxy_id")
    project_id = _validate_registry_uuid(entry["project_id"], "project_id")
    hostname = entry["hostname"]
    raw_url = entry["url"]
    if (
        not isinstance(hostname, str)
        or not hostname.strip()
        or hostname != hostname.strip()
        or len(hostname) > 128
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in hostname)
    ):
        raise ValueError("Static proxy registry hostname is invalid")
    if (
        not isinstance(raw_url, str)
        or len(raw_url) > 2048
        or any(ch.isspace() or ord(ch) < 0x20 for ch in raw_url)
        or "?" in raw_url
        or "#" in raw_url
    ):
        raise ValueError("Static proxy registry URL is invalid")
    try:
        parts = urlsplit(raw_url)
        port = parts.port
    except ValueError:
        raise ValueError("Static proxy registry URL is invalid") from None
    if (
        parts.scheme not in {"http", "https"}
        or not parts.netloc
        or parts.username is not None
        or parts.password is not None
        or parts.path not in {"", "/"}
        or port is None
        or not 1 <= port <= 65535
    ):
        raise ValueError("Static proxy registry URL must be an HTTP(S) origin with an explicit port")

    host = _validate_registry_host(parts.hostname or "")
    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    url = urlunsplit((parts.scheme, netloc, "", "", ""))
    return ProxyInfo(
        proxy_id=proxy_id,
        hostname=hostname,
        project_id=project_id,
        container_id=None,
        image=None,
        url=url,
        console_port=port,
        discovered_via="static_config",
    )


def load_static_proxy_registry(raw: Optional[str] = None) -> list["ProxyInfo"]:
    """Parse and validate a small, out-of-band proxy registry JSON array."""
    if raw is None:
        raw = os.getenv("PROXY_STATIC_REGISTRY", "")
    if not raw:
        return []
    if len(raw.encode("utf-8")) > MAX_STATIC_REGISTRY_BYTES:
        raise ValueError("PROXY_STATIC_REGISTRY exceeds the supported size")
    try:
        entries = json.loads(raw, object_pairs_hook=_reject_duplicate_json_keys)
    except (json.JSONDecodeError, UnicodeError, ValueError):
        raise ValueError("PROXY_STATIC_REGISTRY must contain a JSON array") from None
    if not isinstance(entries, list) or len(entries) > MAX_STATIC_PROXY_ENTRIES:
        raise ValueError("PROXY_STATIC_REGISTRY must be an array of at most 64 entries")

    proxies: list[ProxyInfo] = []
    seen_ids: set[str] = set()
    for entry in entries:
        proxy = _proxy_from_static_entry(entry)
        if proxy.proxy_id in seen_ids:
            raise ValueError("PROXY_STATIC_REGISTRY contains duplicate proxy IDs")
        seen_ids.add(proxy.proxy_id)
        proxies.append(proxy)
    return proxies


def load_helper_proxy_registry(
    path: str = HELPER_SNAPSHOT_PATH,
    now: Optional[float] = None,
) -> tuple[list["ProxyInfo"], bool]:
    """Read a fresh, bounded, allowlisted snapshot; return (records, available)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        file_descriptor = os.open(path, flags)
    except FileNotFoundError:
        return [], False
    except OSError:
        raise ValueError("Isolated discovery snapshot cannot be read") from None

    try:
        metadata = os.fstat(file_descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_HELPER_SNAPSHOT_BYTES:
            raise ValueError("Isolated discovery snapshot is invalid")
        with os.fdopen(file_descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_HELPER_SNAPSHOT_BYTES + 1)
    finally:
        os.close(file_descriptor)
    if len(raw) > MAX_HELPER_SNAPSHOT_BYTES:
        raise ValueError("Isolated discovery snapshot exceeds the supported size")
    try:
        payload = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_json_keys)
    except (UnicodeError, json.JSONDecodeError, ValueError):
        raise ValueError("Isolated discovery snapshot is invalid") from None
    if not isinstance(payload, dict) or set(payload) != {"generated_at", "proxies"}:
        raise ValueError("Isolated discovery snapshot is invalid")
    generated_at = payload["generated_at"]
    timestamp_now = now if now is not None else time.time()
    if (
        isinstance(generated_at, bool)
        or not isinstance(generated_at, float)
        or not math.isfinite(generated_at)
        or generated_at > timestamp_now + 60
        or timestamp_now - generated_at > MAX_HELPER_SNAPSHOT_AGE_SECONDS
    ):
        return [], False
    entries = payload["proxies"]
    if not isinstance(entries, list) or len(entries) > MAX_STATIC_PROXY_ENTRIES:
        raise ValueError("Isolated discovery snapshot is invalid")

    proxies: list[ProxyInfo] = []
    seen_ids: set[str] = set()
    expected = {"proxy_id", "hostname", "project_id", "container_id", "image", "url", "console_port"}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != expected:
            raise ValueError("Isolated discovery snapshot is invalid")
        static_fields = {key: entry[key] for key in ("proxy_id", "hostname", "project_id", "url")}
        proxy = _proxy_from_static_entry(static_fields)
        container_id = entry["container_id"]
        image = entry["image"]
        if (
            not isinstance(container_id, str)
            or not _CONTAINER_ID_RE.fullmatch(container_id)
            or not isinstance(image, str)
            or len(image) > 256
            or image.split("@", 1)[0].rsplit(":", 1)[0] not in _ALLOWED_IMAGE_REPOSITORIES
        ):
            raise ValueError("Isolated discovery snapshot is invalid")
        port = entry["console_port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("Isolated discovery snapshot is invalid")
        if port != proxy.console_port or proxy.proxy_id in seen_ids:
            raise ValueError("Isolated discovery snapshot is invalid")
        proxy.container_id = container_id[:12]
        proxy.image = image
        proxy.discovered_via = "isolated_helper"
        seen_ids.add(proxy.proxy_id)
        proxies.append(proxy)
    return proxies, True


class ProxyInfo:
    """Minimal identifying information for a registered lab proxy."""

    def __init__(
        self,
        proxy_id: str,
        hostname: str,
        project_id: str,
        container_id: Optional[str],
        image: Optional[str],
        url: str,
        console_port: int,
        discovered_via: str,
    ):
        self.proxy_id = proxy_id
        self.hostname = hostname
        self.project_id = project_id
        self.container_id = container_id
        self.image = image
        self.url = url
        self.console_port = console_port
        self.discovered_via = discovered_via

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proxy_id": self.proxy_id,
            "hostname": self.hostname,
            "project_id": self.project_id,
            "container_id": self.container_id,
            "image": self.image,
            "url": self.url,
            "console_port": self.console_port,
            "discovered_via": self.discovered_via,
        }


class DockerProxyDiscovery:
    """Backward-compatible registry facade; the API process never talks to Docker."""

    def __init__(
        self,
        gns3_host: str = "localhost",
        gns3_port: int = 80,
        gns3_username: str = "admin",
        gns3_password: str = "",
    ):
        # Retain the old constructor signature for in-repository callers, but
        # controller credentials and Docker access now belong to the helper.
        del gns3_host, gns3_port, gns3_username, gns3_password
        self.static_proxies = load_static_proxy_registry()
        self.helper_proxies: list[ProxyInfo] = []
        self.helper_available = False
        self.helper_required = _env_flag("PROXY_DISCOVERY_HELPER_REQUIRED", False)

    @property
    def registry_available(self) -> bool:
        # The API process itself is always a valid host-proxy target. When no
        # remote registry source is configured, the host is the complete set
        # unless the operator explicitly requires the discovery helper.
        return bool(self.static_proxies) or self.helper_available or not self.helper_required

    @property
    def inventory_complete(self) -> bool:
        """Whether the configured registry sources prove the full proxy set."""
        return self.registry_available and (not self.helper_required or self.helper_available)

    @property
    def discovery_mode(self) -> str:
        if self.static_proxies and self.helper_available:
            return "static_and_helper"
        if self.static_proxies:
            return "static"
        if self.helper_available:
            return "isolated_helper"
        if not self.helper_required:
            return "host_only"
        return "unavailable"

    async def discover_proxies(self) -> List[ProxyInfo]:
        try:
            self.helper_proxies, self.helper_available = load_helper_proxy_registry()
        except ValueError as exc:
            logger.warning("Ignoring invalid isolated discovery snapshot (%s)", type(exc).__name__)
            self.helper_proxies = []
            self.helper_available = False

        static_ids = {proxy.proxy_id for proxy in self.static_proxies}
        helper_proxies = [
            proxy for proxy in self.helper_proxies if proxy.proxy_id not in static_ids
        ]
        return list(self.static_proxies) + helper_proxies

    def close(self) -> None:
        """Compatibility no-op; the separate helper owns the Docker client."""
