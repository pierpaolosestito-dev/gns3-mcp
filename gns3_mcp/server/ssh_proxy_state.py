"""Concurrency-safe helpers for per-project SSH proxy ownership and cleanup."""

import asyncio
import inspect
import json
import os
import threading
from contextlib import asynccontextmanager
from functools import wraps
from typing import Any, AsyncIterator, Awaitable, Callable, Hashable, TypeVar
from urllib.parse import quote, urlsplit
from uuid import UUID
from weakref import WeakValueDictionary

import httpx

from ssh_proxy_client import SSH_PROXY_AUTH, create_ssh_proxy_client

_gns3_host = os.getenv("GNS3_HOST", "localhost")
SSH_PROXY_URL = os.getenv("SSH_PROXY_URL", f"http://{_gns3_host}:8022")
MAX_PROXY_RECORDS = 64
MAX_PROXY_SESSIONS = 16
MAX_REGISTRY_RESPONSE_BYTES = 128 * 1024
MAX_SESSION_RESPONSE_BYTES = 64 * 1024
PROXY_REQUEST_TIMEOUT_SECONDS = 4.0
PROXY_INVENTORY_DEADLINE_SECONDS = 12.0
PROXY_REQUEST_CONCURRENCY = 8

_locks: WeakValueDictionary[Hashable, asyncio.Lock] = WeakValueDictionary()
_locks_guard = threading.Lock()


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return normalized if normalized == value else None


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate key in proxy response")
        result[key] = value
    return result


def ssh_mapping_key(project_id: str | None, node_name: str) -> tuple[str, str] | None:
    """Return a project-scoped mapping key; never infer a project from node name."""
    if _canonical_uuid(project_id) is None or not isinstance(node_name, str) or not node_name:
        return None
    return project_id, node_name


def _valid_proxy_origin(raw_url: Any) -> tuple[str, str] | None:
    if (
        not isinstance(raw_url, str)
        or not raw_url
        or len(raw_url) > 2048
        or any(character.isspace() or ord(character) < 0x20 for character in raw_url)
    ):
        return None
    try:
        parsed = urlsplit(raw_url)
        port = parsed.port
    except ValueError:
        return None
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or port is None
        or not 1 <= port <= 65535
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        return None
    host = parsed.hostname
    if host.lower().rstrip(".") == "localhost":
        host = _gns3_host
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    return f"{parsed.scheme}://{host}:{port}", host


def _validate_registry_record(record: Any, seen_ids: set[str]) -> dict[str, str] | None:
    expected_fields = {
        "proxy_id",
        "hostname",
        "project_id",
        "container_id",
        "image",
        "url",
        "console_port",
        "discovered_via",
    }
    if not isinstance(record, dict) or set(record) != expected_fields:
        return None
    proxy_id = _canonical_uuid(record.get("proxy_id"))
    project_id = _canonical_uuid(record.get("project_id"))
    hostname = record.get("hostname")
    console_port = record.get("console_port")
    discovered_via = record.get("discovered_via")
    if (
        proxy_id is None
        or project_id is None
        or proxy_id in seen_ids
        or not isinstance(hostname, str)
        or not hostname
        or len(hostname) > 128
        or hostname != hostname.strip()
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in hostname)
        or isinstance(console_port, bool)
        or not isinstance(console_port, int)
        or not 1 <= console_port <= 65535
        or discovered_via not in {"static_config", "isolated_helper"}
        or record.get("container_id") is not None
        and not isinstance(record.get("container_id"), str)
        or record.get("image") is not None
        and not isinstance(record.get("image"), str)
    ):
        return None
    origin = _valid_proxy_origin(record.get("url"))
    if origin is None:
        return None
    url, _ = origin
    if urlsplit(url).port != console_port or not SSH_PROXY_AUTH.allows_url(url):
        return None
    container_id = record.get("container_id")
    image = record.get("image")
    if discovered_via == "static_config":
        if container_id is not None or image is not None:
            return None
    elif (
        not isinstance(container_id, str)
        or len(container_id) != 12
        or any(character not in "0123456789abcdefABCDEF" for character in container_id)
        or not isinstance(image, str)
        or len(image) > 256
        or image.split("@", 1)[0].rsplit(":", 1)[0]
        not in {"chistokhinsv/gns3-ssh-proxy", "docker.io/chistokhinsv/gns3-ssh-proxy"}
    ):
        return None
    seen_ids.add(proxy_id)
    return {
        "url": url.rstrip("/"),
        "proxy_id": proxy_id,
        "hostname": hostname,
        "project_id": project_id,
        "type": "gns3_internal",
    }


def _valid_registry_envelope(payload: Any) -> bool:
    """Validate the complete response shape used by the paired proxy version."""
    fields = {
        "available",
        "inventory_complete",
        "discovery_mode",
        "proxies",
        "count",
        "message",
        "tftp_enabled",
        "tftp_port",
        "tftp_root",
        "http_proxy_enabled",
        "service_status_note",
    }
    if not isinstance(payload, dict) or set(payload) != fields:
        return False
    mode = payload.get("discovery_mode")
    if (
        payload.get("available") is not True
        or payload.get("inventory_complete") is not True
        or mode not in {"host_only", "static", "isolated_helper", "static_and_helper"}
        or payload.get("message") is not None
        or isinstance(payload.get("count"), bool)
        or not isinstance(payload.get("count"), int)
        or not isinstance(payload.get("proxies"), list)
        or len(payload["proxies"]) > MAX_PROXY_RECORDS
        or payload["count"] != len(payload["proxies"])
        or payload.get("tftp_enabled") is not None
        and not isinstance(payload.get("tftp_enabled"), bool)
        or payload.get("tftp_port") != 69
        or isinstance(payload.get("tftp_port"), bool)
        or not isinstance(payload.get("tftp_root"), str)
        or not payload["tftp_root"]
        or len(payload["tftp_root"]) > 4096
        or payload.get("http_proxy_enabled") is not None
        and not isinstance(payload.get("http_proxy_enabled"), bool)
        or not isinstance(payload.get("service_status_note"), str)
        or len(payload["service_status_note"]) > 1024
    ):
        return False

    proxy_records = payload["proxies"]
    static_records = [record for record in proxy_records if isinstance(record, dict) and record.get("discovered_via") == "static_config"]
    helper_records = [record for record in proxy_records if isinstance(record, dict) and record.get("discovered_via") == "isolated_helper"]
    if mode == "host_only" and proxy_records:
        return False
    if mode == "static" and (not static_records or len(static_records) != len(proxy_records)):
        return False
    if mode == "isolated_helper" and len(helper_records) != len(proxy_records):
        return False
    if mode == "static_and_helper" and not static_records:
        return False

    return True


async def _read_bounded_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    max_bytes: int,
    params: dict[str, str] | None = None,
) -> tuple[int, Any]:
    async with client.stream("GET", url, params=params) as response:
        if response.status_code != 200:
            return response.status_code, None
        body = bytearray()
        async for chunk in response.aiter_bytes():
            if len(body) + len(chunk) > max_bytes:
                raise ValueError("proxy inventory response exceeds its size limit")
            body.extend(chunk)
    return 200, json.loads(body, object_pairs_hook=_reject_duplicate_json_keys)


def _validate_session_record(session: Any) -> dict[str, Any] | None:
    expected_fields = {
        "connected",
        "node_name",
        "project_id",
        "session_id",
        "device_type",
        "host",
        "buffer_size",
        "total_commands",
        "created_at",
        "persist",
    }
    if not isinstance(session, dict) or set(session) != expected_fields:
        return None
    node_name = session.get("node_name")
    session_id = _canonical_uuid(session.get("session_id"))
    project_id = session.get("project_id")
    if project_id is not None and _canonical_uuid(project_id) is None:
        return None
    if (
        not isinstance(node_name, str)
        or not node_name
        or len(node_name) > 128
        or any(ord(character) < 0x20 or ord(character) == 0x7F for character in node_name)
        or session_id is None
        or session.get("connected") is not True
        or session.get("persist") is not False
        or isinstance(session.get("buffer_size"), bool)
        or not isinstance(session.get("buffer_size"), int)
        or session["buffer_size"] < 0
        or isinstance(session.get("total_commands"), bool)
        or not isinstance(session.get("total_commands"), int)
        or session["total_commands"] < 0
    ):
        return None
    for field_name in ("device_type", "host"):
        field_value = session.get(field_name)
        if field_value is not None and (not isinstance(field_value, str) or len(field_value) > 253):
            return None
    created_at = session.get("created_at")
    if not isinstance(created_at, str):
        return None
    try:
        from datetime import datetime

        datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    except ValueError:
        return None
    return session


async def _fetch_authorized_proxy_targets(
    client: httpx.AsyncClient,
) -> tuple[list[dict[str, str]] | None, str]:
    status_code, registry_data = await _read_bounded_json(
        client,
        f"{SSH_PROXY_URL.rstrip('/')}/proxy/registry",
        max_bytes=MAX_REGISTRY_RESPONSE_BYTES,
    )
    if status_code != 200:
        return None, "registry_unavailable"
    if not _valid_registry_envelope(registry_data):
        return None, "registry_incomplete"
    records = registry_data.get("proxies")
    count = registry_data.get("count")
    if (
        registry_data.get("available") is not True
        or registry_data.get("inventory_complete") is not True
        or registry_data.get("discovery_mode")
        not in {"host_only", "static", "isolated_helper", "static_and_helper"}
        or not isinstance(records, list)
        or len(records) > MAX_PROXY_RECORDS
        or isinstance(count, bool)
        or not isinstance(count, int)
        or count != len(records)
    ):
        return None, "registry_incomplete"

    targets = [
        {
            "url": SSH_PROXY_URL.rstrip("/"),
            "proxy_id": "host",
            "hostname": "Host",
            "type": "host",
        }
    ]
    seen_ids: set[str] = set()
    seen_urls = {targets[0]["url"]: "host"}
    for record in records:
        target = _validate_registry_record(record, seen_ids)
        if target is None:
            return None, "registry_incomplete"
        existing_id = seen_urls.get(target["url"])
        if existing_id is not None:
            if existing_id != "host" and existing_id != target["proxy_id"]:
                return None, "registry_incomplete"
            continue
        seen_urls[target["url"]] = target["proxy_id"]
        targets.append(target)
    return targets, "complete"


async def fetch_authorized_proxy_targets(
    *, timeout_seconds: float = PROXY_REQUEST_TIMEOUT_SECONDS
) -> tuple[list[dict[str, str]] | None, str]:
    """Read and validate the complete authorized proxy registry without session data."""
    try:
        async with create_ssh_proxy_client(timeout=timeout_seconds) as client:
            return await _fetch_authorized_proxy_targets(client)
    except Exception:
        return None, "registry_unavailable"


async def resolve_authorized_proxy_url(proxy_id: str) -> tuple[str | None, str]:
    """Resolve a registry ID only through its validated, authenticated origin."""
    if proxy_id == "host":
        return SSH_PROXY_URL.rstrip("/"), "complete"
    targets, status = await fetch_authorized_proxy_targets()
    if targets is None:
        return None, status
    for target in targets:
        if target["proxy_id"] == proxy_id:
            return target["url"], "complete"
    return None, "proxy_not_found"


async def fetch_authorized_proxy_session_inventories(
    *,
    timeout_seconds: float = PROXY_INVENTORY_DEADLINE_SECONDS,
) -> tuple[list[tuple[dict[str, str], list[dict[str, Any]]]] | None, str]:
    """Read bounded inventories from the host and every authorized proxy."""
    try:
        async def read_all() -> tuple[list[tuple[dict[str, str], list[dict[str, Any]]]] | None, str]:
            async with create_ssh_proxy_client(
                timeout=min(PROXY_REQUEST_TIMEOUT_SECONDS, timeout_seconds)
            ) as client:
                targets, registry_status = await _fetch_authorized_proxy_targets(client)
                if targets is None:
                    return None, registry_status

                semaphore = asyncio.Semaphore(PROXY_REQUEST_CONCURRENCY)

                async def fetch_one(
                    target: dict[str, str],
                ) -> tuple[dict[str, str], list[dict[str, Any]]]:
                    async with semaphore:
                        code, payload = await _read_bounded_json(
                            client,
                            f"{target['url']}/ssh/sessions",
                            max_bytes=MAX_SESSION_RESPONSE_BYTES,
                        )
                    if code != 200 or not isinstance(payload, list) or len(payload) > MAX_PROXY_SESSIONS:
                        raise ValueError("proxy session inventory is unavailable or malformed")
                    sessions: list[dict[str, Any]] = []
                    seen_scopes: set[tuple[str | None, str]] = set()
                    for item in payload:
                        validated = _validate_session_record(item)
                        if validated is None:
                            raise ValueError("proxy session inventory contains an invalid record")
                        scope = (validated["project_id"], validated["node_name"])
                        if scope in seen_scopes:
                            raise ValueError("proxy session inventory contains duplicate identities")
                        seen_scopes.add(scope)
                        sessions.append(validated)
                    return target, sessions

                inventories = await asyncio.gather(*(fetch_one(target) for target in targets))
                return list(inventories), "complete"

        return await asyncio.wait_for(read_all(), timeout=timeout_seconds)
    except Exception:
        return None, "inventory_incomplete"


async def recover_ssh_proxy_mapping(
    app: Any,
    project_id: str,
    node_name: str,
    *,
    timeout_seconds: float = PROXY_INVENTORY_DEADLINE_SECONDS,
) -> tuple[str | None, str]:
    """Recover an exact session owner from a complete, bounded proxy inventory."""
    mapping_key = ssh_mapping_key(project_id, node_name)
    if mapping_key is None:
        return None, "invalid_scope"
    mapping = getattr(app, "ssh_proxy_mapping", app)
    cached = mapping.get(mapping_key)
    if isinstance(cached, str) and cached:
        return cached, "cached"

    inventories, status = await fetch_authorized_proxy_session_inventories(
        timeout_seconds=timeout_seconds
    )
    if inventories is None:
        return None, status

    matches: list[str] = []
    legacy_name_matches = 0
    for target, sessions in inventories:
        for session in sessions:
            if session["node_name"] != node_name:
                continue
            session_project_id = session["project_id"]
            if session_project_id is None:
                legacy_name_matches += 1
            elif session_project_id == project_id:
                matches.append(target["url"])

    if legacy_name_matches or len(matches) > 1:
        return None, "ambiguous"
    if not matches:
        return None, "not_found"
    mapping[mapping_key] = matches[0]
    return matches[0], "recovered"


async def cleanup_ssh_sessions_for_project(
    app: Any,
    project_id: str,
    *,
    keep_nodes: list[str] | None = None,
    clean_all: bool = True,
    timeout_seconds: float = PROXY_INVENTORY_DEADLINE_SECONDS,
) -> dict[str, Any]:
    """Disconnect selected exact project-scoped sessions across authorized proxies."""
    if _canonical_uuid(project_id) is None:
        return {"status": "incomplete", "reason": "invalid_scope", "cleaned": [], "busy": [], "unresolved": []}
    deadline = asyncio.get_running_loop().time() + timeout_seconds
    inventories, inventory_status = await fetch_authorized_proxy_session_inventories(
        timeout_seconds=max(0.001, deadline - asyncio.get_running_loop().time())
    )
    if inventories is None:
        return {
            "status": "incomplete",
            "reason": inventory_status,
            "cleaned": [],
            "busy": [],
            "unresolved": [],
        }

    project_sessions: list[tuple[dict[str, str], dict[str, Any]]] = [
        (proxy, session)
        for proxy, sessions in inventories
        for session in sessions
        if session["project_id"] == project_id
    ]
    preserve = set(keep_nodes or [])
    targets = [
        (proxy, session)
        for proxy, session in project_sessions
        if clean_all or session["node_name"] not in preserve
    ]
    kept = [
        {"node_name": session["node_name"], "proxy_id": proxy["proxy_id"]}
        for proxy, session in project_sessions
        if not clean_all and session["node_name"] in preserve
    ]
    semaphore = asyncio.Semaphore(PROXY_REQUEST_CONCURRENCY)
    mapping = getattr(app, "ssh_proxy_mapping", app)

    async def disconnect_one(
        proxy: dict[str, str], session: dict[str, Any]
    ) -> tuple[dict[str, str], dict[str, Any], bool, str]:
        async with semaphore:
            async with ssh_proxy_node_lock(session["node_name"], project_id):
                async with create_ssh_proxy_client(
                    timeout=PROXY_REQUEST_TIMEOUT_SECONDS
                ) as client:
                    try:
                        removed, result = await disconnect_ssh_proxy_session(
                            client,
                            proxy["url"],
                            session["node_name"],
                            project_id=project_id,
                            timeout=PROXY_REQUEST_TIMEOUT_SECONDS,
                        )
                        return proxy, session, removed, result
                    except Exception:
                        return proxy, session, False, "transport_error"

    outcomes: list[tuple[dict[str, str], dict[str, Any], bool, str]] = []
    cleanup_outcome_unknown = False
    remaining = deadline - asyncio.get_running_loop().time()
    if targets and remaining <= 0:
        cleanup_outcome_unknown = True
    elif targets:
        try:
            outcomes = await asyncio.wait_for(
                asyncio.gather(*(disconnect_one(proxy, session) for proxy, session in targets)),
                timeout=remaining,
            )
        except Exception:
            cleanup_outcome_unknown = True

    cleaned: list[dict[str, str]] = []
    busy: list[dict[str, str]] = []
    unresolved: list[dict[str, str]] = []
    if cleanup_outcome_unknown:
        unresolved.extend(
            {"node_name": session["node_name"], "proxy_id": proxy["proxy_id"]}
            for proxy, session in targets
        )

    # If the bounded batch was cancelled or could not be collected, no partial
    # disconnect result is trusted; each target remains explicitly unresolved.
    if cleanup_outcome_unknown:
        outcomes = []
    cleaned_keys: set[tuple[str, str, str]] = set()
    for proxy, session, removed, result in outcomes:
        entry = {
            "node_name": session["node_name"],
            "proxy_id": proxy["proxy_id"],
        }
        if removed:
            cleaned.append(entry)
            cleaned_keys.add((project_id, session["node_name"], proxy["url"].rstrip("/")))
        elif result == "SSH_SESSION_BUSY":
            busy.append(entry)
        else:
            unresolved.append(entry)

    # A complete preflight proves that mappings without a corresponding session
    # are stale. Retain mappings for every target whose teardown was not confirmed.
    observed_keys = {
        (project_id, session["node_name"], proxy["url"].rstrip("/"))
        for proxy, session in project_sessions
    }
    for key, proxy_url in list(mapping.items()):
        if not isinstance(key, tuple) or len(key) != 2 or key[0] != project_id:
            continue
        scoped = (project_id, key[1], str(proxy_url).rstrip("/"))
        if scoped in cleaned_keys or scoped not in observed_keys:
            mapping.pop(key, None)

    status = "complete" if not busy and not unresolved and len(outcomes) == len(targets) else "partial"
    return {
        "status": status,
        "proxies_scanned": len(inventories),
        "sessions_found": len(project_sessions),
        "cleaned": [item["node_name"] for item in cleaned],
        "cleaned_by_proxy": cleaned,
        "kept": [item["node_name"] for item in kept],
        "kept_by_proxy": kept,
        "busy": busy,
        "unresolved": unresolved,
    }


async def ssh_proxy_node_lock(node_name: str, project_id: str | None = None) -> AsyncIterator[None]:
    """Serialize configure, disconnect, and node-delete cleanup for one node."""
    lock_key: Hashable = (project_id, node_name)
    with _locks_guard:
        lock = _locks.get(lock_key)
        if lock is None:
            lock = asyncio.Lock()
            _locks[lock_key] = lock
    async with lock:
        yield


F = TypeVar("F", bound=Callable[..., Awaitable[Any]])


def serialize_ssh_proxy_node(function: F) -> F:
    """Decorator for async helpers whose signature contains node_name."""
    signature = inspect.signature(function)

    @wraps(function)
    async def wrapper(*args: Any, **kwargs: Any) -> Any:
        bound = signature.bind_partial(*args, **kwargs)
        node_name = bound.arguments.get("node_name")
        if not isinstance(node_name, str) or not node_name:
            return await function(*args, **kwargs)
        app = bound.arguments.get("app")
        project_id = bound.arguments.get("project_id") or getattr(app, "current_project_id", None)
        async with ssh_proxy_node_lock(node_name, project_id):
            return await function(*args, **kwargs)

    return wrapper  # type: ignore[return-value]


async def disconnect_ssh_proxy_session(
    client: Any,
    proxy_url: str,
    node_name: str,
    *,
    project_id: str | None = None,
    timeout: float = 5.0,
) -> tuple[bool, str]:
    """Delete one named session and validate the proxy's idempotent response."""
    path_node = quote(node_name, safe="")
    response = await client.delete(
        f"{proxy_url.rstrip('/')}/ssh/session/{path_node}",
        params={"project_id": project_id} if project_id else None,
        timeout=timeout,
    )
    if response.status_code != 200:
        if response.status_code == 409:
            try:
                detail = response.json().get("detail", {})
                code = detail.get("error_code") if isinstance(detail, dict) else None
                if code == "SSH_SESSION_BUSY":
                    return False, code
            except Exception:
                pass
        return False, f"http_{response.status_code}"
    try:
        payload = response.json()
    except Exception:
        return False, "invalid_response"
    if not isinstance(payload, dict) or payload.get("node_name") != node_name:
        return False, "invalid_response"
    if payload.get("project_id") != project_id:
        return False, "invalid_response"
    if payload.get("status") not in {"disconnected", "already_disconnected"}:
        return False, "invalid_response"
    return True, payload["status"]
