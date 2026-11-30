"""Selective, conditional isolation and restoration of one node's links."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID

from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import active_operation_receipt
from tools.link_update_tools import (
    _LINK_UPDATE_DETAIL_MAX_BYTES,
    _STRONG_ETAG,
    _safe_detail,
)

_PLAN_KEY = secrets.token_bytes(32)
_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_MAX_NODES = 5000
_MAX_LINKS = 5000
_MAX_INCIDENT_LINKS = 64
_MAX_OUTPUT_BYTES = 128 * 1024
_REQUEST_TIMEOUT_SECONDS = 12.0
_SNAPSHOT_TIMEOUT_SECONDS = 75.0
_OPERATION_TIMEOUT_SECONDS = 180.0
_ISOLATION_TTL_SECONDS = 24 * 60 * 60
_MAX_ISOLATIONS = 256
_UUID_TEXT = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

_REGISTRY_LOCK = threading.RLock()
_ISOLATIONS: dict[str, dict[str, Any]] = {}
_BUSY_HANDLES: set[str] = set()


class _SnapshotError(ValueError):
    pass


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or _UUID_TEXT.fullmatch(value) is None:
        raise _SnapshotError(f"{field} must be a canonical UUID")
    try:
        normalized = str(UUID(value))
    except ValueError as exc:
        raise _SnapshotError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise _SnapshotError(f"{field} must be a canonical UUID")
    return normalized


def _server_identity(gns3: Any) -> str:
    base_url = getattr(gns3, "base_url", None)
    if not isinstance(base_url, str) or not base_url:
        return "unknown-controller"
    try:
        parsed = urlsplit(base_url)
        hostname, port = parsed.hostname, parsed.port
    except ValueError:
        return "unknown-controller"
    if not parsed.scheme or not hostname:
        return "unknown-controller"
    host = hostname.casefold()
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme.casefold()}://{host}{f':{port}' if port is not None else ''}"


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _fingerprint(value: Any) -> str:
    return hmac.new(_PLAN_KEY, _canonical_json(value).encode("utf-8"), hashlib.sha256).hexdigest()


def _isolation_id(plan_sha256: str) -> str:
    token = hmac.new(
        _PLAN_KEY,
        b"isolation-handle:" + plan_sha256.encode("ascii"),
        hashlib.sha256,
    ).hexdigest()
    return f"iso_{token}"


def _prune_registry_locked(now: float) -> None:
    expired = [
        token
        for token, record in _ISOLATIONS.items()
        if record.get("expires_at", 0.0) <= now
    ]
    for token in expired:
        _ISOLATIONS.pop(token, None)
        _BUSY_HANDLES.discard(token)


def _registry_capacity_available() -> bool:
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        return len(_ISOLATIONS) < _MAX_ISOLATIONS


def _lookup_handle(token: str) -> dict[str, Any] | None:
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        record = _ISOLATIONS.get(token)
        return json.loads(json.dumps(record)) if record is not None else None


def _claim_handle(token: str) -> tuple[dict[str, Any] | None, str | None]:
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        record = _ISOLATIONS.get(token)
        if record is None:
            return None, "isolation_handle_missing_expired_or_invalidated"
        if token in _BUSY_HANDLES:
            return None, "isolation_handle_already_in_use"
        _BUSY_HANDLES.add(token)
        return json.loads(json.dumps(record)), None


def _create_handle(token: str, record: dict[str, Any]) -> str | None:
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        if token in _ISOLATIONS:
            return "isolation_handle_already_exists"
        if len(_ISOLATIONS) >= _MAX_ISOLATIONS:
            return "isolation_registry_full"
        _ISOLATIONS[token] = record
        _BUSY_HANDLES.add(token)
        return None


def _release_handle(token: str) -> None:
    with _REGISTRY_LOCK:
        _BUSY_HANDLES.discard(token)


def _add_isolated_link(token: str, link_id: str, endpoints: list[dict[str, int | str]]) -> None:
    with _REGISTRY_LOCK:
        record = _ISOLATIONS.get(token)
        if record is not None:
            record["links"][link_id] = endpoints


def _remove_isolated_links(token: str, link_ids: set[str]) -> None:
    with _REGISTRY_LOCK:
        record = _ISOLATIONS.get(token)
        if record is None:
            return
        for link_id in link_ids:
            record["links"].pop(link_id, None)
        if not record["links"]:
            _ISOLATIONS.pop(token, None)
            _BUSY_HANDLES.discard(token)


def _remove_isolated_links_if_idle(token: str, link_ids: set[str]) -> bool:
    """Reconcile externally restored links only when no confirmed restore is running."""
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        if token in _BUSY_HANDLES:
            return False
        record = _ISOLATIONS.get(token)
        if record is None:
            return False
        for link_id in link_ids:
            record["links"].pop(link_id, None)
        if not record["links"]:
            _ISOLATIONS.pop(token, None)
        return True


def _discard_empty_handle(token: str) -> None:
    with _REGISTRY_LOCK:
        record = _ISOLATIONS.get(token)
        if record is not None and not record.get("links"):
            _ISOLATIONS.pop(token, None)
        _BUSY_HANDLES.discard(token)


def _current_handle_links(token: str) -> list[str]:
    with _REGISTRY_LOCK:
        _prune_registry_locked(time.monotonic())
        record = _ISOLATIONS.get(token)
        return sorted(record["links"]) if record is not None else []


def _endpoint_key(endpoint: Any) -> tuple[str, int, int]:
    node_id = _canonical_uuid(getattr(endpoint, "node_id", None), "endpoint.node_id")
    adapter = getattr(endpoint, "adapter_number", None)
    port = getattr(endpoint, "port_number", None)
    if type(adapter) is not int or adapter < 0 or type(port) is not int or port < 0:
        raise _SnapshotError("link endpoint port identity is incomplete")
    return node_id, adapter, port


def _endpoint_payload(endpoints: list[Any]) -> list[dict[str, int | str]]:
    payload = [
        {"node_id": node_id, "adapter_number": adapter, "port_number": port}
        for node_id, adapter, port in (_endpoint_key(item) for item in endpoints)
    ]
    return sorted(
        payload,
        key=lambda item: (item["node_id"], item["adapter_number"], item["port_number"]),
    )


def _inventory_endpoint_payload(raw: Any) -> list[dict[str, int | str]]:
    if not isinstance(raw, list) or len(raw) != 2:
        raise _SnapshotError("link inventory endpoint list is incomplete")
    endpoints: list[dict[str, int | str]] = []
    for endpoint in raw:
        if not isinstance(endpoint, dict):
            raise _SnapshotError("link inventory contains an invalid endpoint")
        node_id = _canonical_uuid(endpoint.get("node_id"), "endpoint.node_id")
        adapter = endpoint.get("adapter_number")
        port = endpoint.get("port_number")
        if type(adapter) is not int or adapter < 0 or type(port) is not int or port < 0:
            raise _SnapshotError("link inventory endpoint ports are incomplete")
        endpoints.append({"node_id": node_id, "adapter_number": adapter, "port_number": port})
    return sorted(
        endpoints,
        key=lambda item: (item["node_id"], item["adapter_number"], item["port_number"]),
    )


async def _read_project(gns3: Any, project_id: str) -> dict[str, Any]:
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_PROJECTS_MAX_BYTES),
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(projects, list) or len(projects) > 10000:
        raise _SnapshotError("project inventory is incomplete or exceeds its record limit")
    seen: set[str] = set()
    matches: list[dict[str, Any]] = []
    for item in projects:
        if not isinstance(item, dict):
            raise _SnapshotError("project inventory contains an invalid record")
        candidate = _canonical_uuid(item.get("project_id"), "project_id")
        if candidate in seen:
            raise _SnapshotError("project inventory contains duplicate IDs")
        seen.add(candidate)
        if candidate == project_id:
            matches.append(item)
    if len(matches) != 1:
        raise _SnapshotError("target project is missing or ambiguous")
    status = matches[0].get("status")
    if not isinstance(status, str) or len(status) > 64:
        raise _SnapshotError("project status is unavailable")
    locked = await asyncio.wait_for(
        gns3.get_project_locked(project_id, max_response_bytes=1024),
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    if type(locked) is not bool:
        raise _SnapshotError("project lock state is unavailable")
    name = matches[0].get("name")
    return {
        "server": _server_identity(gns3),
        "project_id": project_id,
        "name": name if isinstance(name, str) and len(name) <= 255 else None,
        "status": status,
        "locked": locked,
    }


async def _read_node(gns3: Any, project_id: str, node_id: str) -> dict[str, Any]:
    nodes = await asyncio.wait_for(
        gns3.get_nodes(project_id, max_response_bytes=_INVENTORY_MAX_BYTES),
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(nodes, list) or len(nodes) > _MAX_NODES:
        raise _SnapshotError("node inventory is incomplete or exceeds its record limit")
    seen: set[str] = set()
    matches: list[dict[str, Any]] = []
    for item in nodes:
        if not isinstance(item, dict):
            raise _SnapshotError("node inventory contains an invalid record")
        candidate = _canonical_uuid(item.get("node_id"), "node_id")
        if candidate in seen:
            raise _SnapshotError("node inventory contains duplicate IDs")
        seen.add(candidate)
        if candidate == node_id:
            matches.append(item)
    if len(matches) != 1:
        raise _SnapshotError("target node is missing or ambiguous")
    node = matches[0]
    name, node_type, status, locked = (
        node.get("name"),
        node.get("node_type"),
        node.get("status"),
        node.get("locked"),
    )
    if (
        not isinstance(name, str)
        or len(name) > 255
        or not isinstance(node_type, str)
        or len(node_type) > 64
        or not isinstance(status, str)
        or len(status) > 64
        or type(locked) is not bool
    ):
        raise _SnapshotError("target node identity or lock fields are incomplete")
    return {
        "node_id": node_id,
        "name": name,
        "node_type": node_type,
        "status": status,
        "locked": locked,
    }


async def _read_incident_inventory(
    gns3: Any, project_id: str, node_id: str
) -> list[dict[str, Any]]:
    links = await asyncio.wait_for(
        gns3.get_links(project_id, max_response_bytes=_INVENTORY_MAX_BYTES),
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    if not isinstance(links, list) or len(links) > _MAX_LINKS:
        raise _SnapshotError("link inventory is incomplete or exceeds its record limit")
    seen: set[str] = set()
    incident: list[dict[str, Any]] = []
    for item in links:
        if not isinstance(item, dict):
            raise _SnapshotError("link inventory contains an invalid record")
        link_id = _canonical_uuid(item.get("link_id"), "link_id")
        if link_id in seen:
            raise _SnapshotError("link inventory contains duplicate IDs")
        seen.add(link_id)
        endpoints = _inventory_endpoint_payload(item.get("nodes"))
        if any(endpoint["node_id"] == node_id for endpoint in endpoints):
            incident.append({"link_id": link_id, "endpoints": endpoints})
    if len(incident) > _MAX_INCIDENT_LINKS:
        raise _SnapshotError(f"target has more than {_MAX_INCIDENT_LINKS} incident links")
    return sorted(incident, key=lambda item: item["link_id"])


async def _read_link(gns3: Any, project_id: str, link_id: str) -> dict[str, Any]:
    raw, etag = await asyncio.wait_for(
        gns3.get_link_with_etag(
            project_id,
            link_id,
            max_response_bytes=_LINK_UPDATE_DETAIL_MAX_BYTES,
        ),
        timeout=_REQUEST_TIMEOUT_SECONDS,
    )
    detail, _ = _safe_detail(raw, project_id, link_id)
    if detail.suspend is None or type(detail.suspend) is not bool:
        raise _SnapshotError("link suspend state is unavailable")
    strong_etag = (
        etag
        if isinstance(etag, str) and len(etag) <= 512 and _STRONG_ETAG.fullmatch(etag)
        else None
    )
    return {
        "etag": strong_etag,
        "suspend": detail.suspend,
        "endpoints": _endpoint_payload(detail.nodes or []),
    }


async def _read_snapshot(gns3: Any, project_id: str, node_id: str) -> dict[str, Any]:
    async def inventories() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        return await asyncio.gather(
            _read_project(gns3, project_id),
            _read_node(gns3, project_id, node_id),
            _read_incident_inventory(gns3, project_id, node_id),
        )

    project, node, incident = await asyncio.wait_for(
        inventories(), timeout=_SNAPSHOT_TIMEOUT_SECONDS
    )
    semaphore = asyncio.Semaphore(4)

    async def read_one(item: dict[str, Any]) -> dict[str, Any]:
        async with semaphore:
            current = await _read_link(gns3, project_id, item["link_id"])
        if current["endpoints"] != item["endpoints"]:
            raise _SnapshotError("link endpoint inventory changed during the snapshot")
        return {
            "link_id": item["link_id"],
            "suspend": current["suspend"],
            "etag": current["etag"],
            "endpoints": current["endpoints"],
        }

    links = await asyncio.wait_for(
        asyncio.gather(*(read_one(item) for item in incident)),
        timeout=_SNAPSHOT_TIMEOUT_SECONDS,
    )
    return {"project": project, "node": node, "links": links}


async def _read_guard(
    gns3: Any, project_id: str, link_id: str
) -> tuple[dict[str, Any], dict[str, Any]]:
    project, link = await asyncio.wait_for(
        asyncio.gather(_read_project(gns3, project_id), _read_link(gns3, project_id, link_id)),
        timeout=_SNAPSHOT_TIMEOUT_SECONDS,
    )
    return project, link


def _snapshot_plan(
    snapshot: dict[str, Any],
    *,
    action: str,
    operation_ids: list[str],
    isolation_id: str | None,
    original_ids: list[str] | None = None,
) -> tuple[dict[str, Any], list[str]]:
    blockers: list[str] = []
    if snapshot["project"]["server"] == "unknown-controller":
        blockers.append("controller_identity_unavailable")
    if snapshot["project"]["status"].casefold() not in {"open", "opened"}:
        blockers.append("project_not_open")
    if snapshot["project"]["locked"] is not False:
        blockers.append("project_locked_or_unknown")
    link_rows = []
    for link in snapshot["links"]:
        if link["etag"] is None and link["link_id"] in operation_ids:
            blockers.append(f"link_etag_unavailable:{link['link_id']}")
        link_rows.append(
            {
                "link_id": link["link_id"],
                "suspend": link["suspend"],
                "etag": link["etag"],
                "endpoints": link["endpoints"],
            }
        )
    plan = {
        "server": snapshot["project"]["server"],
        "project": snapshot["project"],
        "node": snapshot["node"],
        "action": action,
        "links": link_rows,
        "operation_link_ids": operation_ids,
        "original_link_ids": original_ids or [],
        "isolation_id": isolation_id,
    }
    return plan, blockers


def _public_plan(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "server": plan["server"],
        "project": plan["project"],
        "node": plan["node"],
        "action": plan["action"],
        "incident_links": [
            {
                "link_id": item["link_id"],
                "suspend_before": item["suspend"],
                "will_set_suspend": plan["action"] == "isolate"
                if item["link_id"] in plan["operation_link_ids"]
                else None,
                "endpoints": item["endpoints"],
            }
            for item in plan["links"]
        ],
        "already_restored_link_ids": [
            link_id
            for link_id in plan["original_link_ids"]
            if link_id not in plan["operation_link_ids"]
        ]
        if plan["action"] == "restore_connectivity"
        else [],
        "isolation_id": plan["isolation_id"],
        "confirmation_scope": (
            "This confirmation and isolation handle are process-local; server restart "
            "invalidates them."
        ),
    }


def _result(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > _MAX_OUTPUT_BYTES:
        return json.dumps(
            {
                "status": "invalid_response",
                "failure_category": "node_connectivity_output_over_limit",
            }
        )
    return encoded


def _preview(
    plan: dict[str, Any],
    fingerprint: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return _result(
        {
            "status": status,
            "message": message,
            "plan": _public_plan(plan),
            "blockers": blockers or [],
            "plan_sha256": fingerprint,
            "confirmation_required": status == "ready_for_confirmation",
            "next_action": (
                "Repeat with confirm=true and this exact expected_plan_sha256. Preserve "
                "isolation_id for selective restoration."
                if status == "ready_for_confirmation"
                else None
            ),
        }
    )


def _handle_error(status: str, message: str, reason: str) -> str:
    return _result(
        {
            "status": status,
            "message": message,
            "failure_category": reason,
            "next_action": (
                "Inspect the exact project/node/link state. Do not use native unisolate "
                "to restore this operation."
            ),
        }
    )


async def _build_plan(
    gns3: Any,
    project_id: str,
    node_id: str,
    *,
    action: str,
    record: dict[str, Any] | None,
) -> tuple[dict[str, Any], str, list[str]]:
    snapshot = await _read_snapshot(gns3, project_id, node_id)
    link_by_id = {item["link_id"]: item for item in snapshot["links"]}
    if action == "isolate":
        operation_ids = [item["link_id"] for item in snapshot["links"] if item["suspend"] is False]
        pre_suspended = [item["link_id"] for item in snapshot["links"] if item["suspend"] is True]
        plan, blockers = _snapshot_plan(
            snapshot,
            action=action,
            operation_ids=operation_ids,
            isolation_id=None,
            original_ids=pre_suspended,
        )
        token = _isolation_id(_fingerprint(plan)) if operation_ids else None
        plan["isolation_id"] = token
        plan_sha256 = _fingerprint(plan)
        return plan, plan_sha256, blockers

    if record is None:
        raise _SnapshotError("isolation handle is not available")
    stored_links = record.get("links")
    if not isinstance(stored_links, dict) or not stored_links:
        raise _SnapshotError("isolation handle has no pending links")
    original_ids = sorted(stored_links)
    operation_ids: list[str] = []
    for link_id in original_ids:
        observed = link_by_id.get(link_id)
        if observed is None:
            raise _SnapshotError("an isolated link is no longer incident to the target node")
        if observed["endpoints"] != stored_links[link_id]:
            raise _SnapshotError("an isolated link endpoint identity changed")
        if observed["suspend"] is True:
            operation_ids.append(link_id)
    plan, blockers = _snapshot_plan(
        snapshot,
        action=action,
        operation_ids=operation_ids,
        isolation_id=record["isolation_id"],
        original_ids=original_ids,
    )
    plan_sha256 = _fingerprint(plan)
    return plan, plan_sha256, blockers


def _plan_matches(plan: dict[str, Any], expected: str | None) -> bool:
    return (
        isinstance(expected, str)
        and re.fullmatch(r"[a-fA-F0-9]{64}", expected) is not None
        and hmac.compare_digest(expected.casefold(), _fingerprint(plan))
    )


async def _execute(
    gns3: Any,
    plan: dict[str, Any],
    *,
    isolation_id: str | None,
) -> str:
    started = time.monotonic()
    desired_suspend = plan["action"] == "isolate"
    expected_suspend = not desired_suspend
    plan_links = {item["link_id"]: item for item in plan["links"]}
    completed: list[str] = []
    results: list[dict[str, Any]] = []
    terminal_status: str | None = None
    terminal_reason: str | None = None
    receipt = active_operation_receipt()

    def finish_link_receipt_target() -> None:
        if (
            receipt is None
            or receipt.scope != "node_mutation"
            or receipt.current_operation != "node_mutation"
            or receipt.current_action not in {"isolate", "restore_connectivity"}
            or receipt.current_target_id is None
        ):
            return
        target_id = receipt.current_target_id
        outcome = next(
            (item for item in reversed(results) if item.get("link_id") == target_id),
            None,
        )
        status = outcome.get("status") if isinstance(outcome, dict) else None
        if status in {"suspended_and_verified", "restored_and_verified"}:
            receipt.finish("completed")
        elif status == "restored_state_observed":
            receipt.finish("partial")
        elif status is not None:
            receipt.finish("uncertain")
        elif receipt.current_dispatched:
            receipt.finish("uncertain")
        else:
            receipt.finish("not_attempted")

    if plan["action"] == "restore_connectivity" and isolation_id:
        already_restored = set(plan["original_link_ids"]).difference(plan["operation_link_ids"])
        if already_restored:
            _remove_isolated_links(isolation_id, already_restored)

    for index, link_id in enumerate(plan["operation_link_ids"], start=1):
        finish_link_receipt_target()
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.begin_node_target(
                plan["action"],
                target_id=link_id,
                target_index=index,
            )
        remaining_seconds = _OPERATION_TIMEOUT_SECONDS - (time.monotonic() - started)
        if remaining_seconds <= 0:
            terminal_status, terminal_reason = "partial_or_uncertain", "operation_deadline_exceeded"
            break
        before = plan_links[link_id]
        try:
            project_now, link_now = await asyncio.wait_for(
                _read_guard(gns3, plan["project"]["project_id"], link_id),
                timeout=min(_SNAPSHOT_TIMEOUT_SECONDS, remaining_seconds),
            )
        except asyncio.TimeoutError:
            terminal_status, terminal_reason = "partial_or_uncertain", "link_recheck_timeout"
            break
        except Exception as exc:
            terminal_status, terminal_reason = "stale_plan", type(exc).__name__
            break
        if (
            project_now["server"] != plan["server"]
            or project_now["status"].casefold() not in {"open", "opened"}
            or project_now["locked"] is not False
            or link_now["etag"] != before["etag"]
            or link_now["endpoints"] != before["endpoints"]
            or link_now["suspend"] is not expected_suspend
        ):
            terminal_status, terminal_reason = "stale_plan", "project_or_link_changed_before_put"
            break
        try:
            ensure_mutations_allowed("conditional node connectivity update")
        except MutationPolicyError:
            terminal_status, terminal_reason = "blocked", "mutation_policy_read_only"
            break
        except ValueError:
            terminal_status, terminal_reason = "blocked", "invalid_mutation_policy"
            break

        controller_acknowledged = False
        response_status: int | None = None
        error_type: str | None = None
        response_valid = False
        request_cancelled: asyncio.CancelledError | None = None
        try:
            remaining_seconds = _OPERATION_TIMEOUT_SECONDS - (time.monotonic() - started)
            if remaining_seconds <= 0:
                terminal_status, terminal_reason = (
                    "partial_or_uncertain",
                    "operation_deadline_exceeded_before_put",
                )
                break
            response, _response_etag = await asyncio.wait_for(
                gns3.update_link_with_etag(
                    plan["project"]["project_id"],
                    link_id,
                    {"suspend": desired_suspend},
                    if_match=link_now["etag"],
                    max_response_bytes=_LINK_UPDATE_DETAIL_MAX_BYTES,
                ),
                timeout=min(_REQUEST_TIMEOUT_SECONDS, remaining_seconds),
            )
            controller_acknowledged = True
            response_valid = isinstance(response, dict) and response.get("link_id") == link_id
            if (
                isinstance(response, dict)
                and response.get("project_id")
                not in (None, plan["project"]["project_id"])
            ):
                response_valid = False
            if not response_valid:
                error_type = "InvalidLinkUpdateResponse"
        except MutationPolicyError:
            terminal_status, terminal_reason = "blocked", "mutation_policy_read_only"
            break
        except asyncio.CancelledError as exc:
            request_cancelled = exc
            error_type = "CancelledError"
        except Exception as exc:
            error_type = type(exc).__name__
            response_status = getattr(getattr(exc, "response", None), "status_code", None)

        if receipt is not None and receipt.scope == "node_mutation":
            receipt.set_phase("readback")
        readback_task = asyncio.create_task(
            _read_link(gns3, plan["project"]["project_id"], link_id)
        )
        try:
            observed = await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_REQUEST_TIMEOUT_SECONDS + 1
            )
        except asyncio.CancelledError as exc:
            try:
                observed = await asyncio.wait_for(
                    asyncio.shield(readback_task), timeout=_REQUEST_TIMEOUT_SECONDS + 1
                )
            except Exception:
                observed = None
            if receipt is not None and receipt.scope == "node_mutation":
                receipt.mark_readback(
                    observed is not None and observed["suspend"] is desired_suspend
                )
            if observed is not None and observed["endpoints"] == before["endpoints"]:
                if (
                    desired_suspend
                    and controller_acknowledged
                    and response_valid
                    and observed["suspend"] is True
                ):
                    _add_isolated_link(isolation_id or "", link_id, before["endpoints"])
                elif desired_suspend is False and observed["suspend"] is False:
                    _remove_isolated_links(isolation_id or "", {link_id})
            raise request_cancelled or exc
        except Exception as exc:
            if request_cancelled is not None:
                raise request_cancelled
            terminal_status, terminal_reason = (
                "partial_or_uncertain",
                f"readback_{type(exc).__name__}",
            )
            results.append(
                {
                    "link_id": link_id,
                    "status": "partial_or_uncertain",
                    "controller_acknowledged": controller_acknowledged,
                    "http_status": response_status,
                    "error_type": error_type,
                    "readback_error_type": type(exc).__name__,
                }
            )
            break
        if receipt is not None and receipt.scope == "node_mutation":
            receipt.mark_readback(observed["suspend"] is desired_suspend)
        if request_cancelled is not None:
            if desired_suspend is False and observed["suspend"] is False:
                _remove_isolated_links(isolation_id or "", {link_id})
            raise request_cancelled

        if observed["endpoints"] != before["endpoints"]:
            terminal_status, terminal_reason = (
                "partial_or_uncertain",
                "link_endpoints_changed_after_dispatch",
            )
            results.append(
                {
                    "link_id": link_id,
                    "status": "partial_or_uncertain",
                    "controller_acknowledged": controller_acknowledged,
                    "observed_suspend": observed["suspend"],
                    "error_type": error_type,
                }
            )
            break

        if observed["suspend"] is desired_suspend:
            if desired_suspend:
                if controller_acknowledged and response_valid:
                    _add_isolated_link(isolation_id or "", link_id, before["endpoints"])
                    completed.append(link_id)
                    results.append(
                        {
                            "link_id": link_id,
                            "status": "suspended_and_verified",
                            "controller_acknowledged": True,
                        }
                    )
                    continue
                terminal_status, terminal_reason = (
                    "partial_or_uncertain",
                    "suspend_observed_without_acknowledged_put",
                )
                results.append(
                    {
                        "link_id": link_id,
                        "status": "partial_or_uncertain",
                        "controller_acknowledged": False,
                        "observed_suspend": True,
                        "error_type": error_type,
                    }
                )
                break
            _remove_isolated_links(isolation_id or "", {link_id})
            completed.append(link_id)
            results.append(
                {
                    "link_id": link_id,
                    "status": "restored_and_verified"
                    if controller_acknowledged and response_valid
                    else "restored_state_observed",
                    "controller_acknowledged": controller_acknowledged,
                }
            )
            continue

        if response_status == 412:
            terminal_status, terminal_reason = "stale_plan", "etag_precondition_failed"
        elif (
            not controller_acknowledged
            and response_status is not None
            and 400 <= response_status < 500
            and observed["suspend"] is expected_suspend
        ):
            terminal_status, terminal_reason = (
                "failed",
                "controller_rejected_put_and_state_unchanged",
            )
        else:
            terminal_status, terminal_reason = (
                "partial_or_uncertain",
                "requested_suspend_state_not_observed",
            )
        results.append(
            {
                "link_id": link_id,
                "status": terminal_status,
                "controller_acknowledged": controller_acknowledged,
                "http_status": response_status,
                "error_type": error_type,
                "observed_suspend": observed["suspend"],
            }
        )
        break

    finish_link_receipt_target()
    remaining = _current_handle_links(isolation_id) if isolation_id else []
    if plan["action"] == "isolate" and isolation_id and not remaining:
        with _REGISTRY_LOCK:
            if isolation_id in _ISOLATIONS:
                _ISOLATIONS.pop(isolation_id, None)
    if plan["action"] == "restore_connectivity" and isolation_id and not remaining:
        with _REGISTRY_LOCK:
            _ISOLATIONS.pop(isolation_id, None)

    if terminal_status is None:
        status = "completed"
        message = (
            "Every requested link state was reconciled by a conditional PUT and "
            "bounded read-back."
        )
    elif completed:
        status = "partial_or_uncertain" if terminal_status == "partial_or_uncertain" else "partial"
        message = (
            "The sequence stopped at the first non-completed link. Inspect the per-link "
            "results and do not retry without a fresh preview."
        )
    else:
        status = terminal_status
        message = (
            "No further link mutation was attempted after the first failed or stale "
            "precondition."
        )

    return _result(
        {
            "status": status,
            "message": message,
            "action": plan["action"],
            "project_id": plan["project"]["project_id"],
            "node_id": plan["node"]["node_id"],
            "isolation_id": isolation_id if remaining else None,
            "controller_acknowledged_link_ids": [
                item["link_id"]
                for item in results
                if item.get("controller_acknowledged") is True
            ],
            "reconciled_link_ids": completed,
            "not_attempted_link_ids": [
                link_id
                for link_id in plan["operation_link_ids"]
                if link_id not in {item["link_id"] for item in results}
            ],
            "remaining_restore_link_ids": remaining,
            "results": results,
            "failure_category": terminal_reason,
            "retry_policy": (
                "No automatic retry or rollback; obtain a fresh preview after inspecting "
                "the exact topology."
            ),
        }
    )


async def node_connectivity_plan_impl(
    gns3: Any,
    project_id: str,
    node_id: str,
    *,
    action: str,
    isolation_id: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview and reconcile isolate/restore using per-link If-Match updates."""
    project_uuid = _canonical_uuid(project_id, "project_id")
    node_uuid = _canonical_uuid(node_id, "node_id")
    if action not in {"isolate", "restore_connectivity"}:
        raise ValueError("unsupported node connectivity action")
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")
    if action == "isolate" and isolation_id is not None:
        raise ValueError("isolation_id is only accepted by 'restore_connectivity'")

    record: dict[str, Any] | None = None
    token: str | None = None
    if action == "restore_connectivity":
        if not isinstance(isolation_id, str) or not re.fullmatch(r"iso_[a-f0-9]{64}", isolation_id):
            return _handle_error(
                "blocked",
                "Selective restoration requires the opaque isolation_id returned by an "
                "isolate preview.",
                "isolation_handle_required",
            )
        token = isolation_id
        record = _lookup_handle(token)
        if record is None:
            return _handle_error(
                "blocked",
                "This isolation handle is expired, unknown in this process, or invalidated "
                "by a server restart.",
                "isolation_handle_missing_expired_or_invalidated",
            )
        if record.get("project_id") != project_uuid or record.get("node_id") != node_uuid:
            return _handle_error(
                "blocked",
                "The handle is bound to a different exact project/node.",
                "isolation_handle_target_mismatch",
            )
        if record.get("server") != _server_identity(gns3):
            return _handle_error(
                "blocked",
                "The handle belongs to a different controller identity.",
                "isolation_handle_controller_mismatch",
            )

    try:
        plan, plan_sha256, blockers = await _build_plan(
            gns3,
            project_uuid,
            node_uuid,
            action=action,
            record=record,
        )
    except asyncio.TimeoutError:
        return _handle_error(
            "timed_out",
            "The bounded topology snapshot timed out before any mutation.",
            "node_connectivity_snapshot_timeout",
        )
    except Exception as exc:
        return _handle_error(
            "blocked",
            "A complete safe topology snapshot could not be obtained; no link mutation was sent.",
            type(exc).__name__,
        )

    if action == "isolate" and plan["operation_link_ids"] and not _registry_capacity_available():
        blockers.append("isolation_registry_full")
    if action == "restore_connectivity" and token:
        record = _lookup_handle(token)
        if record is None:
            return _handle_error(
                "blocked",
                "The isolation handle expired during snapshot collection.",
                "isolation_handle_missing_expired_or_invalidated",
            )
    if blockers:
        return _preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No link was changed because a project/link precondition is unavailable.",
            blockers=blockers,
        )
    if not plan["operation_link_ids"]:
        if action == "restore_connectivity" and token:
            if _remove_isolated_links_if_idle(token, set(plan["original_link_ids"])):
                plan["isolation_id"] = None
                plan_sha256 = _fingerprint(plan)
        return _preview(
            plan,
            plan_sha256,
            status="already_satisfied",
            message=(
                "All incident links were already suspended; no restoration handle was created."
                if action == "isolate"
                else (
                    "No pending link remains in this handle; the original unsuspended "
                    "state is already observed."
                )
            ),
        )
    if not confirm:
        return _preview(
            plan,
            plan_sha256,
            status="ready_for_confirmation",
            message=(
                "Review the exact incident links and confirm this fingerprint to apply "
                "sequential conditional updates."
            ),
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
    ):
        return _preview(
            plan,
            plan_sha256,
            status="confirmation_required",
            message=(
                "No link was changed; provide the exact 64-character fingerprint "
                "returned by the preview."
            ),
        )
    if not _plan_matches(plan, expected_plan_sha256):
        return _preview(
            plan,
            plan_sha256,
            status="plan_changed",
            message="The required plan fingerprint does not match; no link was changed.",
        )

    # Re-read the complete project/node/link snapshot and require the same plan
    # immediately before the first conditional update.
    try:
        fresh_plan, fresh_sha256, fresh_blockers = await _build_plan(
            gns3,
            project_uuid,
            node_uuid,
            action=action,
            record=record,
        )
    except asyncio.TimeoutError:
        return _preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No link was changed because the final topology recheck timed out.",
            blockers=["final_recheck_timeout"],
        )
    except Exception as exc:
        return _preview(
            plan,
            plan_sha256,
            status="blocked",
            message="No link was changed because the final topology recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _preview(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="No link was changed because a precondition no longer holds.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_sha256, expected_plan_sha256.casefold()):
        return _preview(
            fresh_plan,
            fresh_sha256,
            status="plan_changed",
            message=(
                "Project, node, incident links, endpoint mapping, suspend state, or ETag "
                "changed during final recheck; no link was changed."
            ),
        )
    if not fresh_plan["operation_link_ids"]:
        if action == "restore_connectivity" and token:
            if _remove_isolated_links_if_idle(token, set(fresh_plan["original_link_ids"])):
                fresh_plan["isolation_id"] = None
                fresh_sha256 = _fingerprint(fresh_plan)
        return _preview(
            fresh_plan,
            fresh_sha256,
            status="already_satisfied",
            message="The requested state became satisfied during final recheck; no PUT was sent.",
        )

    if action == "isolate":
        token = fresh_plan.get("isolation_id")
        if not isinstance(token, str):
            return _preview(
                fresh_plan,
                fresh_sha256,
                status="blocked",
                message="No opaque restore handle could be assigned.",
                blockers=["isolation_handle_unavailable"],
            )
        reservation_error = _create_handle(
            token,
            {
                "isolation_id": token,
                "server": fresh_plan["server"],
                "project_id": project_uuid,
                "node_id": node_uuid,
                "created_at": time.monotonic(),
                "expires_at": time.monotonic() + _ISOLATION_TTL_SECONDS,
                "links": {},
            },
        )
        if reservation_error:
            return _preview(
                fresh_plan,
                fresh_sha256,
                status="blocked",
                message="No link was changed because a restore handle could not be reserved.",
                blockers=[reservation_error],
            )
    else:
        assert token is not None
        record, claim_error = _claim_handle(token)
        if claim_error or record is None:
            return _preview(
                fresh_plan,
                fresh_sha256,
                status="blocked",
                message="No link was changed because the isolation handle is unavailable "
                "or already in use.",
                blockers=[claim_error or "isolation_handle_unavailable"],
            )
        current_links = set(record.get("links", {}))
        if current_links != set(fresh_plan["original_link_ids"]):
            _release_handle(token)
            return _preview(
                fresh_plan,
                fresh_sha256,
                status="plan_changed",
                message=(
                    "The pending restoration set changed during final recheck; no link "
                    "was changed."
                ),
            )

    try:
        return await _execute(gns3, fresh_plan, isolation_id=token)
    finally:
        if token:
            if action == "isolate":
                _discard_empty_handle(token)
            _release_handle(token)
