"""Snapshot inventory, lookup, and guarded create/delete plans for GNS3 projects."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING, Any
from uuid import UUID

from models import SnapshotInfo

if TYPE_CHECKING:
    from interfaces import IAppContext


_MAX_SNAPSHOTS = 500
_MAX_TEXT_LENGTH = 4096
_PLAN_KEY = secrets.token_bytes(32)
_ACTIVE_NODE_TYPES = {"qemu", "docker", "dynamips", "vpcs", "vmware", "virtualbox", "iou"}
_ALWAYS_RUNNING_NODE_TYPES = {
    "atm_switch",
    "cloud",
    "ethernet_hub",
    "ethernet_switch",
    "frame_relay_switch",
    "nat",
    "trace_ng",
}
_SAFE_SNAPSHOT_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._ -]{0,126}[A-Za-z0-9])?$")
_WINDOWS_DEVICE_NAME = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$", re.IGNORECASE)


def _canonical_uuid(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError):
        return None
    return normalized if normalized == value else None


def _bounded_text(value: Any, *, optional: bool = False, maximum: int = _MAX_TEXT_LENGTH) -> str | None:
    if optional and value is None:
        return None
    if not isinstance(value, str) or len(value) > maximum or "\x00" in value:
        raise ValueError("snapshot metadata contains an invalid text field")
    return value


def _safe_filename(value: Any) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 512 or not value:
        return None
    if value in {".", ".."} or "/" in value or "\\" in value or ":" in value:
        return None
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return None
    return value


def _snapshot_record(raw: dict[str, Any], project_id: str) -> dict[str, Any]:
    snapshot_id = _canonical_uuid(raw.get("snapshot_id"))
    raw_project_id = _canonical_uuid(raw.get("project_id"))
    name = _bounded_text(raw.get("name"), maximum=512)
    description = _bounded_text(raw.get("description"), optional=True)
    created_at = raw.get("created_at")
    created = _bounded_text(raw.get("created"), optional=True, maximum=64)

    if snapshot_id is None or raw_project_id != project_id:
        raise ValueError("snapshot metadata identity is invalid")
    if type(created_at) is not int or created_at < 0:
        raise ValueError("snapshot metadata timestamp is invalid")
    if name is None:
        raise ValueError("snapshot metadata name is invalid")

    return SnapshotInfo(
        snapshot_id=snapshot_id,
        project_id=project_id,
        name=name,
        filename=_safe_filename(raw.get("filename")),
        description=description,
        created_at=created_at,
        created=created,
    ).model_dump(mode="json")


async def _read_snapshot_inventory(
    app: "IAppContext", project_id: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]] | None, str | None]:
    try:
        projects = await app.gns3.get_projects()
    except asyncio.TimeoutError:
        return None, None, "project_inventory_timeout"
    except Exception:
        return None, None, "project_inventory_unavailable"

    if not isinstance(projects, list):
        return None, None, "project_inventory_invalid"
    matches = [
        item
        for item in projects
        if isinstance(item, dict) and _canonical_uuid(item.get("project_id")) == project_id
    ]
    if len(matches) != 1:
        return None, None, "project_not_found" if not matches else "project_identity_ambiguous"
    raw_project = matches[0]
    project = {
        "project_id": project_id,
        "name": _bounded_text(raw_project.get("name"), maximum=512),
        "status": _bounded_text(raw_project.get("status"), maximum=64),
    }

    try:
        snapshots = await app.gns3.get_snapshots(project_id)
    except asyncio.TimeoutError:
        return project, None, "snapshot_inventory_timeout"
    except Exception:
        return project, None, "snapshot_inventory_unavailable"

    if not isinstance(snapshots, list):
        return project, None, "snapshot_inventory_invalid"
    if len(snapshots) > _MAX_SNAPSHOTS:
        return project, None, "snapshot_inventory_exceeds_limit"
    try:
        records = [_snapshot_record(item, project_id) for item in snapshots]
    except (TypeError, ValueError):
        return project, None, "snapshot_inventory_invalid"
    ids = [record["snapshot_id"] for record in records]
    if len(ids) != len(set(ids)):
        return project, None, "snapshot_inventory_duplicate_ids"
    return project, records, None


def _json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _fingerprint(payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hmac.new(_PLAN_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _valid_snapshot_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and _SAFE_SNAPSHOT_NAME.fullmatch(value) is not None
        and not value.endswith((".", " "))
        and value not in {".", ".."}
        and _WINDOWS_DEVICE_NAME.fullmatch(value) is None
    )

async def _read_mutation_state(
    app: "IAppContext", project_id: str, *, include_nodes: bool
) -> tuple[dict[str, Any] | None, str | None]:
    project, snapshots, error = await _read_snapshot_inventory(app, project_id)
    if error:
        return None, error
    assert project is not None and snapshots is not None
    if project.get("status") != "opened":
        return None, "project_must_be_open"

    try:
        locked = await asyncio.wait_for(app.gns3.get_project_locked(project_id), timeout=15)
    except Exception:
        return None, "project_lock_unavailable"
    if type(locked) is not bool:
        return None, "project_lock_unknown"
    if locked:
        return None, "project_locked"

    state: dict[str, Any] = {
        "project": project,
        "project_locked": False,
        "snapshots": snapshots,
    }
    if not include_nodes:
        return state, None

    try:
        raw_nodes = await asyncio.wait_for(app.gns3.get_nodes(project_id), timeout=20)
    except Exception:
        return None, "node_inventory_unavailable"
    if not isinstance(raw_nodes, list) or len(raw_nodes) > 2000:
        return None, "node_inventory_invalid"

    nodes: list[dict[str, str]] = []
    blockers: list[dict[str, str]] = []
    seen_ids: set[str] = set()
    for raw_node in raw_nodes:
        if not isinstance(raw_node, dict):
            return None, "node_inventory_invalid"
        node_id = _canonical_uuid(raw_node.get("node_id"))
        node_type = raw_node.get("node_type")
        status = raw_node.get("status")
        if (
            node_id is None
            or node_id in seen_ids
            or not isinstance(node_type, str)
            or not isinstance(status, str)
            or len(node_type) > 64
            or len(status) > 32
        ):
            return None, "node_inventory_invalid"
        seen_ids.add(node_id)
        nodes.append({"node_id": node_id, "node_type": node_type, "status": status})
        if node_type in _ACTIVE_NODE_TYPES:
            if status != "stopped":
                blockers.append({"node_id": node_id, "reason": "emulated_node_not_stopped"})
        elif node_type in _ALWAYS_RUNNING_NODE_TYPES:
            if status not in {"started", "stopped"}:
                blockers.append({"node_id": node_id, "reason": "always_running_node_state_unknown"})
        else:
            blockers.append({"node_id": node_id, "reason": "node_type_runtime_semantics_unknown"})

    state["nodes"] = sorted(nodes, key=lambda item: item["node_id"])
    state["create_blockers"] = blockers
    return state, None


def _build_mutation_plan(
    app: "IAppContext",
    *,
    action: str,
    state: dict[str, Any],
    snapshot_id: str | None,
    name: str | None,
) -> tuple[dict[str, Any] | None, str | None]:
    snapshots = state["snapshots"]
    if action == "create":
        if not _valid_snapshot_name(name):
            return None, "snapshot_name_unsafe_or_invalid"
        if any(record["name"] == name for record in snapshots):
            return None, "snapshot_name_already_exists"
        if state.get("create_blockers"):
            return None, "project_runtime_not_snapshot_safe"
        summary = {
            "action": action,
            "target_server": getattr(app.gns3, "base_url", None),
            "state": state,
            "request": {"name": name},
        }
        return summary, None

    selected = next((item for item in snapshots if item["snapshot_id"] == snapshot_id), None)
    if selected is None:
        return None, "snapshot_not_found"
    summary = {
        "action": action,
        "target_server": getattr(app.gns3, "base_url", None),
        "state": state,
        "request": {"snapshot_id": snapshot_id},
        "selected_snapshot": selected,
    }
    return summary, None


def _preview_mutation(
    action: str, plan: dict[str, Any], *, status: str = "preview", reason: str | None = None
) -> dict[str, Any]:
    state = plan["state"]
    project = state["project"]
    response: dict[str, Any] = {
        "status": status,
        "action": action,
        "project": project,
        "project_locked": False,
        "snapshot_count": len(state["snapshots"]),
        "plan_sha256": _fingerprint(plan),
        "confirmation_required": True,
    }
    if action == "create":
        nodes = state.get("nodes", [])
        response["requested_name"] = plan["request"]["name"]
        response["runtime"] = {
            "node_count": len(nodes),
            "emulated_nodes_stopped": sum(
                1 for node in nodes if node["node_type"] in _ACTIVE_NODE_TYPES
            ),
            "always_running_nodes": sum(
                1 for node in nodes if node["node_type"] in _ALWAYS_RUNNING_NODE_TYPES
            ),
        }
        response["impact"] = "Create a project snapshot archive; this does not bundle image files or nested snapshots."
    else:
        selected = plan["selected_snapshot"]
        response["snapshot"] = selected
        response["impact"] = "Irreversibly delete this snapshot archive and its project snapshot entry."
    if reason:
        response["reason"] = reason
    response["limits"] = [
        "GNS3 provides no conditional write token for snapshot actions; state can still race after the final read.",
        "A snapshot contains project files but does not bundle image files or nested snapshots.",
    ]
    response["message"] = "Review this exact plan and repeat with confirm=true and its plan_sha256."
    return response


async def _snapshot_mutation_impl(
    app: "IAppContext",
    *,
    action: str,
    project_id: str,
    snapshot_id: str | None,
    name: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
) -> str:
    if action == "create":
        if snapshot_id is not None:
            return _json({"status": "invalid_arguments", "reason": "snapshot_id_not_allowed_for_create"})
        if not _valid_snapshot_name(name):
            return _json(
                {
                    "status": "invalid_arguments",
                    "reason": "snapshot_name_must_be_safe_ascii_basename",
                    "name_rules": "1-128 ASCII letters/digits/spaces/dot/underscore/hyphen; start and end with alphanumeric",
                }
            )
    elif action == "delete":
        if name is not None:
            return _json({"status": "invalid_arguments", "reason": "name_not_allowed_for_delete"})
        snapshot_id = _canonical_uuid(snapshot_id)
        if snapshot_id is None:
            return _json({"status": "invalid_arguments", "reason": "snapshot_id_must_be_canonical_uuid"})
    else:
        return _json({"status": "invalid_arguments", "reason": "unsupported_snapshot_mutation"})

    if not isinstance(confirm, bool):
        return _json({"status": "invalid_arguments", "reason": "confirm_must_be_boolean"})
    if not confirm and expected_plan_sha256 is not None:
        return _json({"status": "invalid_arguments", "reason": "hash_only_allowed_with_confirmation"})
    if confirm and (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_plan_sha256) is None
    ):
        return _json({"status": "invalid_confirmation", "reason": "exact_plan_sha256_required"})

    project_id = _canonical_uuid(project_id)
    if project_id is None:
        return _json({"status": "invalid_arguments", "reason": "project_id_must_be_canonical_uuid"})

    try:
        state, state_error = await asyncio.wait_for(
            _read_mutation_state(app, project_id, include_nodes=action == "create"), timeout=90
        )
    except asyncio.TimeoutError:
        return _json({"status": "blocked", "reason": "snapshot_preflight_deadline_exceeded"})
    except Exception:
        return _json({"status": "blocked", "reason": "snapshot_preflight_failed"})
    if state_error:
        return _json({"status": "blocked", "reason": state_error, "project_id": project_id})
    assert state is not None

    plan, plan_error = _build_mutation_plan(
        app, action=action, state=state, snapshot_id=snapshot_id, name=name
    )
    if plan_error:
        status = "not_found" if plan_error == "snapshot_not_found" else "blocked"
        response: dict[str, Any] = {"status": status, "reason": plan_error, "project_id": project_id}
        if plan_error == "project_runtime_not_snapshot_safe" and state.get("create_blockers"):
            response["blockers"] = state["create_blockers"]
        return _json(response)
    assert plan is not None
    current_hash = _fingerprint(plan)
    if not confirm:
        return _json(_preview_mutation(action, plan))
    if not hmac.compare_digest(current_hash, expected_plan_sha256 or ""):
        return _json(_preview_mutation(action, plan, status="plan_changed", reason="state_changed_after_preview"))

    try:
        from mutation_policy import MutationPolicyError, ensure_mutations_allowed

        ensure_mutations_allowed(f"snapshot_{action}")
    except MutationPolicyError:
        return _json({"status": "blocked", "reason": "mutation_policy_read_only"})

    before_ids = {record["snapshot_id"] for record in state["snapshots"]}
    request_succeeded = False
    try:
        if action == "create":
            await asyncio.wait_for(app.gns3.create_snapshot(project_id, name or ""), timeout=185)
        else:
            await asyncio.wait_for(app.gns3.delete_snapshot(project_id, snapshot_id or ""), timeout=45)
        request_succeeded = True
    except Exception:
        # Reconcile below; a timed-out or lost response must never trigger an automatic retry.
        pass

    try:
        after_project, after_snapshots, after_error = await asyncio.wait_for(
            _read_snapshot_inventory(app, project_id), timeout=45
        )
    except asyncio.TimeoutError:
        after_project, after_snapshots, after_error = None, None, "snapshot_read_deadline_exceeded"
    except Exception:
        after_project, after_snapshots, after_error = None, None, "snapshot_read_failed"

    if after_error or after_snapshots is None:
        return _json(
            {
                "status": "uncertain",
                "action": action,
                "project_id": project_id,
                "reason": after_error or "snapshot_readback_unavailable",
                "request_response_observed": request_succeeded,
                "retry_safe": False,
            }
        )

    if action == "delete":
        remaining = next(
            (record for record in after_snapshots if record["snapshot_id"] == snapshot_id), None
        )
        if remaining is None:
            return _json(
                {
                    "status": "completed" if request_succeeded else "reconciled_uncertain_response",
                    "action": action,
                    "project_id": project_id,
                    "snapshot_id": snapshot_id,
                    "snapshot_absent_after_request": True,
                    "retry_safe": False,
                }
            )
        return _json(
            {
                "status": "not_applied" if not request_succeeded else "uncertain",
                "action": action,
                "project_id": project_id,
                "snapshot_id": snapshot_id,
                "snapshot_still_present": True,
                "retry_safe": False,
            }
        )

    candidates = [
        record
        for record in after_snapshots
        if record["name"] == name and record["snapshot_id"] not in before_ids
    ]
    if len(candidates) == 1:
        return _json(
            {
                "status": "completed" if request_succeeded else "reconciled_uncertain_response",
                "action": action,
                "project_id": project_id,
                "snapshot": candidates[0],
                "retry_safe": False,
            }
        )
    return _json(
        {
            "status": "uncertain",
            "action": action,
            "project_id": project_id,
            "reason": "created_snapshot_not_uniquely_observed",
            "candidate_snapshot_ids": [item["snapshot_id"] for item in candidates],
            "request_response_observed": request_succeeded,
            "retry_safe": False,
        }
    )


async def snapshot_impl(
    app: "IAppContext",
    *,
    action: str,
    project_id: str,
    snapshot_id: str | None = None,
    name: str | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Read snapshot metadata or preview/confirm snapshot creation and deletion."""
    normalized_project_id = _canonical_uuid(project_id)
    if normalized_project_id is None:
        return _json({"status": "invalid_arguments", "reason": "project_id_must_be_canonical_uuid"})

    if action in {"create", "delete"}:
        return await _snapshot_mutation_impl(
            app,
            action=action,
            project_id=normalized_project_id,
            snapshot_id=snapshot_id,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
        )
    if action not in {"list", "get"}:
        return _json({"status": "invalid_arguments", "reason": "unsupported_snapshot_read_action"})
    if name is not None or confirm or expected_plan_sha256 is not None:
        return _json({"status": "invalid_arguments", "reason": "mutation_fields_not_allowed_for_read"})
    normalized_snapshot_id = _canonical_uuid(snapshot_id) if snapshot_id is not None else None
    if action == "get" and normalized_snapshot_id is None:
        return _json({"status": "invalid_arguments", "reason": "snapshot_id_must_be_canonical_uuid"})
    if action == "list" and snapshot_id is not None:
        return _json({"status": "invalid_arguments", "reason": "snapshot_id_not_allowed_for_list"})

    try:
        project, snapshots, error = await asyncio.wait_for(
            _read_snapshot_inventory(app, normalized_project_id), timeout=45
        )
    except asyncio.TimeoutError:
        return _json({"status": "error", "reason": "snapshot_read_deadline_exceeded"})
    except Exception:
        return _json({"status": "error", "reason": "snapshot_read_failed"})

    if error:
        status = "not_found" if error == "project_not_found" else "error"
        return _json({"status": status, "reason": error, "project_id": normalized_project_id})
    assert project is not None and snapshots is not None

    if action == "list":
        return _json(
            {
                "status": "ok",
                "api_scope": "GET /v3/projects/{project_id}/snapshots",
                "project": project,
                "snapshot_count": len(snapshots),
                "snapshots": snapshots,
            }
        )

    selected = next(
        (record for record in snapshots if record["snapshot_id"] == normalized_snapshot_id), None
    )
    if selected is None:
        return _json(
            {
                "status": "not_found",
                "reason": "snapshot_not_found_in_project_inventory",
                "project_id": normalized_project_id,
                "snapshot_id": normalized_snapshot_id,
            }
        )
    return _json(
        {
            "status": "ok",
            "api_scope": "GET /v3/projects/{project_id}/snapshots (exact local ID selection; no upstream item GET)",
            "project": project,
            "snapshot": selected,
        }
    )
