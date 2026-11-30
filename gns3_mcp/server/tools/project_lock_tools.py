"""Inspect, lock, and unlock every node and drawing in a GNS3 project."""

import asyncio
import hashlib
import hmac
import json
import re
import secrets
import weakref
from typing import TYPE_CHECKING
from uuid import UUID

from mutation_policy import MutationPolicyError

if TYPE_CHECKING:
    from interfaces import IGns3Client

_PROJECT_LOCK_PLAN_KEY = secrets.token_bytes(32)
_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_INVENTORY_MAX_RECORDS = 5_000
_READ_TIMEOUT_SECONDS = 30
_MUTATION_LOCKS: weakref.WeakValueDictionary[str, asyncio.Lock] = weakref.WeakValueDictionary()
_MUTATION_LOCKS_GUARD = asyncio.Lock()


def _canonical_project_id(project_id: str) -> str:
    try:
        normalized = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("project_id must be a canonical UUID") from exc
    if normalized != project_id:
        raise ValueError("project_id must be a canonical UUID")
    return normalized


async def _project_mutation_lock(project_id: str) -> asyncio.Lock:
    async with _MUTATION_LOCKS_GUARD:
        lock = _MUTATION_LOCKS.get(project_id)
        if lock is None:
            lock = asyncio.Lock()
            _MUTATION_LOCKS[project_id] = lock
        return lock


def _consume_task_result(task: asyncio.Task) -> None:
    """Retrieve a detached reconciliation task's result after a second cancellation."""
    try:
        task.result()
    except BaseException:
        pass


async def _reconcile_after_cancellation(
    gns3: "IGns3Client", project_id: str
) -> None:
    """Make one bounded read-only reconciliation attempt, then let cancellation propagate."""
    reconciliation = asyncio.create_task(_read_snapshot(gns3, project_id))
    reconciliation.add_done_callback(_consume_task_result)
    try:
        await asyncio.wait_for(
            asyncio.shield(reconciliation), timeout=3 * _READ_TIMEOUT_SECONDS + 5
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        pass


def _fingerprint(plan: dict) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _PROJECT_LOCK_PLAN_KEY,
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _parse_project_inventory(projects: object, project_id: str) -> str:
    if (
        not isinstance(projects, list)
        or len(projects) > _INVENTORY_MAX_RECORDS
        or any(not isinstance(item, dict) for item in projects)
    ):
        raise ValueError("project inventory is invalid or exceeds its bounds")
    seen_ids: set[str] = set()
    matches: list[dict] = []
    for item in projects:
        raw_id = item.get("project_id")
        if not isinstance(raw_id, str):
            raise ValueError("project inventory contains an invalid project ID")
        try:
            canonical_id = str(UUID(raw_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError("project inventory contains an invalid project ID") from exc
        if canonical_id != raw_id or canonical_id in seen_ids:
            raise ValueError("project inventory contains a noncanonical or duplicate project ID")
        seen_ids.add(canonical_id)
        if canonical_id == project_id:
            matches.append(item)
    if not matches:
        return "not_found"
    if len(matches) != 1:
        raise ValueError("project inventory contains duplicate target records")
    status = matches[0].get("status")
    if status not in {"opened", "closed"}:
        return "unknown"
    return status


def _parse_lock_items(
    records: object, *, id_field: str, kind: str
) -> list[dict[str, object]]:
    if (
        not isinstance(records, list)
        or len(records) > _INVENTORY_MAX_RECORDS
        or any(not isinstance(item, dict) for item in records)
    ):
        raise ValueError(f"{kind} inventory is invalid or exceeds its bounds")
    seen_ids: set[str] = set()
    result: list[dict[str, object]] = []
    for item in records:
        raw_id = item.get(id_field)
        locked = item.get("locked")
        if not isinstance(raw_id, str) or type(locked) is not bool:
            raise ValueError(f"{kind} inventory contains an invalid ID or lock state")
        try:
            canonical_id = str(UUID(raw_id))
        except (ValueError, TypeError, AttributeError) as exc:
            raise ValueError(f"{kind} inventory contains an invalid ID") from exc
        if canonical_id != raw_id or canonical_id in seen_ids:
            raise ValueError(f"{kind} inventory contains a noncanonical or duplicate ID")
        seen_ids.add(canonical_id)
        result.append({"id": canonical_id, "locked": locked})
    return sorted(result, key=lambda entry: str(entry["id"]))


async def _read_snapshot(gns3: "IGns3Client", project_id: str) -> dict:
    """Read and cross-check project status, aggregate lock, nodes, and drawings."""
    projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_INVENTORY_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    initial_status = _parse_project_inventory(projects, project_id)
    if initial_status != "opened":
        return {"project_status": initial_status}

    aggregate, nodes_raw, drawings_raw = await asyncio.wait_for(
        asyncio.gather(
            gns3.get_project_locked(project_id, max_response_bytes=4 * 1024),
            gns3.get_nodes(project_id, max_response_bytes=_INVENTORY_MAX_BYTES),
            gns3.get_drawings(project_id, max_response_bytes=_INVENTORY_MAX_BYTES),
        ),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    if type(aggregate) is not bool:
        raise ValueError("project lock aggregate must be a boolean")
    nodes = _parse_lock_items(nodes_raw, id_field="node_id", kind="node")
    drawings = _parse_lock_items(
        drawings_raw, id_field="drawing_id", kind="drawing"
    )
    if len(nodes) + len(drawings) > _INVENTORY_MAX_RECORDS:
        raise ValueError("combined project lock inventory exceeds its record bound")

    final_projects = await asyncio.wait_for(
        gns3.get_projects(max_response_bytes=_INVENTORY_MAX_BYTES),
        timeout=_READ_TIMEOUT_SECONDS,
    )
    final_status = _parse_project_inventory(final_projects, project_id)
    if final_status != "opened":
        return {"project_status": final_status}

    all_items = nodes + drawings
    expected_aggregate = bool(all_items) and all(item["locked"] is True for item in all_items)
    if aggregate is not expected_aggregate:
        raise ValueError("project lock aggregate disagrees with node/drawing inventory")
    return {
        "project_status": "opened",
        "project_locked": aggregate,
        "nodes": nodes,
        "drawings": drawings,
    }


def _lock_counts(snapshot: dict) -> dict:
    nodes = snapshot["nodes"]
    drawings = snapshot["drawings"]
    all_items = nodes + drawings
    node_locked = sum(item["locked"] is True for item in nodes)
    drawing_locked = sum(item["locked"] is True for item in drawings)
    locked_count = node_locked + drawing_locked
    total = len(all_items)
    if total == 0:
        state = "empty"
    elif locked_count == total:
        state = "locked"
    elif locked_count == 0:
        state = "unlocked"
    else:
        state = "partially_locked"
    return {
        "state": state,
        "project_locked": snapshot["project_locked"],
        "lock_owner": "unknown",
        "node_count": len(nodes),
        "node_locked_count": node_locked,
        "drawing_count": len(drawings),
        "drawing_locked_count": drawing_locked,
        "lockable_item_count": total,
        "locked_item_count": locked_count,
        "unlocked_item_count": total - locked_count,
    }


def _plan(gns3: "IGns3Client", project_id: str, action: str, snapshot: dict) -> dict:
    return {
        "server": getattr(gns3, "base_url", "unknown"),
        "project_id": project_id,
        "action": action,
        "target_locked": action == "lock",
        "project_locked": snapshot["project_locked"],
        "nodes": snapshot["nodes"],
        "drawings": snapshot["drawings"],
    }


def _preview(
    plan: dict,
    snapshot: dict,
    plan_sha256: str | None,
    *,
    status: str = "preview",
) -> str:
    target = "locked" if plan["target_locked"] else "unlocked"
    target_locked = plan["target_locked"]
    node_changes = sum(item["locked"] is not target_locked for item in snapshot["nodes"])
    drawing_changes = sum(
        item["locked"] is not target_locked for item in snapshot["drawings"]
    )
    response = {
        "status": status,
        "dry_run": True,
        "project_id": plan["project_id"],
        "project_status": "opened",
        "action": plan["action"],
        "before": _lock_counts(snapshot),
        "target": target,
        "planned_changes": {
            "node_count": node_changes,
            "drawing_count": drawing_changes,
            "total_count": node_changes + drawing_changes,
        },
        "effects": [
            f"Set every node and drawing lock to {target}",
            "GNS3 persists the topology and emits one update notification for each changed item",
        ],
        "caveats": [
            "The aggregate project lock is true only when the project has at least one node or drawing and every item is locked.",
            "GNS3 provides no If-Match or atomic lock precondition; another client can change the topology or locks after the final read.",
            "This process serializes its own project lock/unlock calls, but does not serialize other MCP tools or external GNS3 clients.",
            "GNS3 exposes no lock owner or lease, and the lock routes provide no conditional token.",
        ],
        "plan_sha256": plan_sha256,
        "message": "No project lock state was changed.",
    }
    response["next_action"] = (
        "Review the affected item counts, then repeat with confirm=True and "
        "expected_plan_sha256 set to this exact plan_sha256."
    )
    return json.dumps(response, indent=2, ensure_ascii=False)


def _state_error(project_id: str, snapshot: dict) -> str | None:
    status = snapshot.get("project_status")
    if status == "opened":
        return None
    if status == "not_found":
        return json.dumps({"status": "not_found", "project_id": project_id}, indent=2)
    return json.dumps(
        {
            "status": "unavailable",
            "project_id": project_id,
            "project_status": status,
            "reason": "project_lock_state_requires_an_open_project",
        },
        indent=2,
    )


def _error_result(project_id: str, exc: Exception) -> str:
    return json.dumps(
        {
            "status": "error",
            "project_id": project_id,
            "failure_category": type(exc).__name__,
            "http_status": getattr(getattr(exc, "response", None), "status_code", None),
        },
        indent=2,
    )


async def project_lock_impl(
    gns3: "IGns3Client",
    action: str,
    project_id: str,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Read project lock state or preview/apply lock/unlock for all topology items."""
    try:
        normalized_id = _canonical_project_id(project_id)
    except ValueError as exc:
        return json.dumps(
            {
                "status": "invalid_target",
                "project_id": project_id,
                "reason": "project_id must be a canonical UUID.",
            },
            indent=2,
        )
    if action not in {"get", "lock", "unlock"}:
        return json.dumps(
            {"status": "invalid_action", "valid_actions": ["get", "lock", "unlock"]},
            indent=2,
        )
    if type(confirm) is not bool:
        return json.dumps({"status": "invalid_input", "field": "confirm"}, indent=2)
    if action == "get" and (confirm or expected_plan_sha256 is not None):
        return json.dumps(
            {"status": "invalid_input", "reason": "get_does_not_accept_confirmation_fields"},
            indent=2,
        )
    if action != "get" and expected_plan_sha256 is not None and (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
    ):
        return json.dumps(
            {
                "status": "invalid_input",
                "field": "expected_plan_sha256",
                "reason": "expected_plan_sha256_must_be_64_hex_characters",
            },
            indent=2,
        )

    try:
        snapshot = await _read_snapshot(gns3, normalized_id)
    except Exception as exc:
        return _error_result(normalized_id, exc)
    state_error = _state_error(normalized_id, snapshot)
    if state_error:
        return state_error

    counts = _lock_counts(snapshot)
    if action == "get":
        return json.dumps(
            {
                "status": "available",
                "project_id": normalized_id,
                "project_status": "opened",
                "lock_state": counts,
                "observation": "bounded_inventory_and_project_aggregate_read_before_and_after; not an atomic snapshot",
            },
            indent=2,
        )

    target_locked = action == "lock"
    if counts["lockable_item_count"] == 0:
        return json.dumps(
            {
                "status": "empty_no_lockable_items",
                "project_id": normalized_id,
                "project_status": "opened",
                "lock_state": counts,
                "message": "GNS3 reports an empty project's aggregate lock as false; no lock request was sent.",
            },
            indent=2,
        )
    if all(
        item["locked"] is target_locked
        for item in snapshot["nodes"] + snapshot["drawings"]
    ):
        return json.dumps(
            {
                "status": "already_satisfied",
                "project_id": normalized_id,
                "project_status": "opened",
                "action": action,
                "lock_state": counts,
                "message": "Every node and drawing already has the requested lock state; no request was sent.",
            },
            indent=2,
        )

    plan = _plan(gns3, normalized_id, action, snapshot)
    plan_sha256 = _fingerprint(plan)
    if not confirm:
        return _preview(plan, snapshot, plan_sha256)
    if expected_plan_sha256 is None:
        return _preview(plan, snapshot, plan_sha256, status="confirmation_required")
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _preview(plan, snapshot, plan_sha256, status="plan_changed")

    operation_lock = await _project_mutation_lock(normalized_id)
    async with operation_lock:
        try:
            latest = await _read_snapshot(gns3, normalized_id)
        except Exception as exc:
            return _error_result(normalized_id, exc)
        latest_state_error = _state_error(normalized_id, latest)
        if latest_state_error:
            return latest_state_error
        latest_plan = _plan(gns3, normalized_id, action, latest)
        latest_hash = _fingerprint(latest_plan)
        if not hmac.compare_digest(plan_sha256, latest_hash):
            return _preview(latest_plan, latest, latest_hash, status="plan_changed")

        # The write guard runs inside the client immediately before the POST.
        request_cancelled: asyncio.CancelledError | None = None
        try:
            if target_locked:
                await gns3.lock_project(normalized_id)
            else:
                await gns3.unlock_project(normalized_id)
            mutation_error: Exception | None = None
        except asyncio.CancelledError as exc:
            # The POST may already have reached GNS3; observe state once, then
            # preserve cancellation instead of retrying or claiming an outcome.
            request_cancelled = exc
        except MutationPolicyError:
            return json.dumps(
                {
                    "status": "blocked_by_policy",
                    "project_id": normalized_id,
                    "message": "GNS3_MCP_MUTATION_POLICY=read_only blocked the request before dispatch.",
                },
                indent=2,
            )
        except Exception as exc:
            mutation_error = exc

        if request_cancelled is not None:
            await _reconcile_after_cancellation(gns3, normalized_id)
            raise request_cancelled

        try:
            readback = await _read_snapshot(gns3, normalized_id)
        except asyncio.CancelledError:
            await _reconcile_after_cancellation(gns3, normalized_id)
            raise
        except Exception as exc:
            return json.dumps(
                {
                    "status": "uncertain",
                    "project_id": normalized_id,
                    "request_error_category": type(mutation_error).__name__ if mutation_error else None,
                    "readback_error_category": type(exc).__name__,
                    "message": "Do not retry blindly; inspect the node/drawing lock state in GNS3 first.",
                },
                indent=2,
            )
        readback_state_error = _state_error(normalized_id, readback)
        if readback_state_error:
            return json.dumps(
                {
                    "status": "uncertain",
                    "project_id": normalized_id,
                    "project_status": readback.get("project_status"),
                    "request_error_category": type(mutation_error).__name__ if mutation_error else None,
                    "message": "The project lock state could not be reconciled after the request.",
                },
                indent=2,
            )
        readback_counts = _lock_counts(readback)
        same_members = (
            [item["id"] for item in latest_plan["nodes"]]
            == [item["id"] for item in readback["nodes"]]
            and [item["id"] for item in latest_plan["drawings"]]
            == [item["id"] for item in readback["drawings"]]
        )
        all_target = all(
            item["locked"] is target_locked
            for item in readback["nodes"] + readback["drawings"]
        ) and same_members
        if mutation_error is None and all_target:
            result_status = "success"
        elif mutation_error is not None and all_target:
            result_status = "target_state_observed_after_request_error"
        elif not same_members:
            result_status = "topology_changed_during_lock_operation"
        elif mutation_error is None:
            result_status = "request_succeeded_but_state_differs"
        else:
            result_status = "partial_or_uncertain"
        return json.dumps(
            {
                "status": result_status,
                "project_id": normalized_id,
                "action": action,
                "lock_state": readback_counts,
                "request_error_category": type(mutation_error).__name__ if mutation_error else None,
                "message": (
                    "Review the read-back and external GNS3 activity before retrying."
                    if result_status != "success"
                    else "Every node and drawing was read back with the requested lock state."
                ),
            },
            indent=2,
        )
