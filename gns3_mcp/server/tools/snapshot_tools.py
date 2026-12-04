"""Snapshot inventory, lookup, and guarded lifecycle plans for GNS3 projects."""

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
from operation_receipts import (
    begin_controller_resource_mutation_action,
    mark_controller_resource_mutation_readback,
)

if TYPE_CHECKING:
    from interfaces import IAppContext


_MAX_SNAPSHOTS = 500
_MAX_TEXT_LENGTH = 4096
_MAX_SNAPSHOT_RESPONSE_BYTES = 8 * 1024 * 1024
_MAX_SNAPSHOT_OUTPUT_BYTES = 4 * 1024 * 1024
_SNAPSHOT_INVENTORY_DEADLINE_SECONDS = 45
_MAX_PROJECT_INVENTORY_BYTES = 16 * 1024 * 1024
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
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _SNAPSHOT_INVENTORY_DEADLINE_SECONDS
    remaining = deadline - loop.time()
    if remaining <= 0:
        return None, None, "project_inventory_timeout"
    try:
        projects = await asyncio.wait_for(
            app.gns3.get_projects(max_response_bytes=_MAX_SNAPSHOT_RESPONSE_BYTES),
            timeout=remaining,
        )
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
        "auto_start": raw_project.get("auto_start") if type(raw_project.get("auto_start")) is bool else None,
    }

    remaining = deadline - loop.time()
    if remaining <= 0:
        return project, None, "snapshot_inventory_timeout"
    try:
        snapshots = await asyncio.wait_for(
            app.gns3.get_snapshots(
                project_id, max_response_bytes=_MAX_SNAPSHOT_RESPONSE_BYTES
            ),
            timeout=remaining,
        )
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


def _snapshot_list_json(project: dict[str, Any], snapshots: list[dict[str, Any]]) -> str:
    """Serialize the full snapshot inventory when it fits, otherwise return a marked prefix."""

    def encode(returned_count: int) -> str:
        omitted_count = len(snapshots) - returned_count
        payload = {
            "status": "partial" if omitted_count else "ok",
            "api_scope": "GET /v3/projects/{project_id}/snapshots",
            "required_privilege": "Snapshot.Audit",
            "project": project,
            "snapshot_count": len(snapshots),
            "returned_count": returned_count,
            "omitted_count": omitted_count,
            "truncated": omitted_count > 0,
            "snapshot_limit": _MAX_SNAPSHOTS,
            "output_byte_limit": _MAX_SNAPSHOT_OUTPUT_BYTES,
            "snapshots": snapshots[:returned_count],
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

    complete = encode(len(snapshots))
    if len(complete.encode("utf-8")) <= _MAX_SNAPSHOT_OUTPUT_BYTES:
        return complete

    low, high = 0, len(snapshots) - 1
    best: str | None = None
    while low <= high:
        middle = (low + high) // 2
        candidate = encode(middle)
        if len(candidate.encode("utf-8")) <= _MAX_SNAPSHOT_OUTPUT_BYTES:
            best = candidate
            low = middle + 1
        else:
            high = middle - 1
    if best is not None:
        return best
    return _json({"status": "error", "reason": "snapshot_output_exceeds_limit"})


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
    app: "IAppContext", project_id: str, *, include_nodes: bool, include_project_inventory: bool = False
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
            if status in {"started", "suspended", "paused"}:
                blockers.append({"node_id": node_id, "reason": "emulated_node_running"})
            elif status != "stopped":
                blockers.append({"node_id": node_id, "reason": "emulated_node_state_unknown"})
        elif node_type in _ALWAYS_RUNNING_NODE_TYPES:
            if status not in {"started", "stopped"}:
                blockers.append({"node_id": node_id, "reason": "always_running_node_state_unknown"})
        else:
            blockers.append({"node_id": node_id, "reason": "node_type_runtime_semantics_unknown"})

    state["nodes"] = sorted(nodes, key=lambda item: item["node_id"])
    state["create_blockers"] = blockers
    if include_project_inventory:
        try:
            raw_links = await asyncio.wait_for(app.gns3.get_links(project_id), timeout=20)
            raw_drawings = await asyncio.wait_for(app.gns3.get_drawings(project_id), timeout=20)
            readme_exists, readme_content = await asyncio.wait_for(
                app.gns3.get_project_readme_state(project_id, max_bytes=1024 * 1024), timeout=20
            )
        except Exception:
            return None, "project_topology_inventory_unavailable"
        if type(readme_exists) is not bool or not isinstance(readme_content, str):
            return None, "project_topology_inventory_invalid"
        try:
            readme_bytes = len(readme_content.encode("utf-8"))
        except UnicodeEncodeError:
            return None, "project_topology_inventory_invalid"
        if (
            not isinstance(raw_links, list)
            or len(raw_links) > 10000
            or not isinstance(raw_drawings, list)
            or len(raw_drawings) > 5000
            or readme_bytes > 1024 * 1024
        ):
            return None, "project_topology_inventory_invalid"
        try:
            encoded = json.dumps(
                {
                    "nodes": raw_nodes,
                    "links": raw_links,
                    "drawings": raw_drawings,
                    "readme_exists": readme_exists,
                    "readme_content": readme_content,
                },
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("utf-8")
        except (TypeError, ValueError):
            return None, "project_topology_inventory_invalid"
        if len(encoded) > _MAX_PROJECT_INVENTORY_BYTES:
            return None, "project_topology_inventory_exceeds_limit"
        state["project_inventory"] = {
            "node_count": len(raw_nodes),
            "link_count": len(raw_links),
            "drawing_count": len(raw_drawings),
            "readme_present": readme_exists,
            "fingerprint": hmac.new(_PLAN_KEY, encoded, hashlib.sha256).hexdigest(),
        }
    return state, None


def _build_mutation_plan(
    app: "IAppContext",
    *,
    action: str,
    state: dict[str, Any],
    snapshot_id: str | None,
    name: str | None,
    allow_without_checkpoint: bool = False,
    checkpoint_name: str | None = None,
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
    if action == "restore":
        blockers = state.get("create_blockers", [])
        if any(blocker["reason"] != "emulated_node_running" for blocker in blockers):
            return None, "project_runtime_unknown"
        checkpoint_will_create = not blockers
        if not checkpoint_will_create and not allow_without_checkpoint:
            return None, "checkpoint_unavailable_requires_opt_in"
        if checkpoint_will_create:
            if checkpoint_name is None:
                inventory_fingerprint = state.get("project_inventory", {}).get("fingerprint")
                if not isinstance(inventory_fingerprint, str):
                    return None, "project_inventory_unknown"
                checkpoint_name = (
                    f"mcp-prerestore-{snapshot_id[:8]}-{inventory_fingerprint[:10]}"
                )
            if not _valid_snapshot_name(checkpoint_name):
                return None, "checkpoint_name_unsafe_or_invalid"
            if any(record["name"] == checkpoint_name for record in snapshots):
                return None, "checkpoint_name_already_exists"
        elif checkpoint_name is not None:
            return None, "checkpoint_name_not_allowed_without_checkpoint"

        return {
            "action": action,
            "target_server": getattr(app.gns3, "base_url", None),
            "state": state,
            "request": {
                "snapshot_id": snapshot_id,
                "allow_without_checkpoint": allow_without_checkpoint,
                "checkpoint_name": checkpoint_name,
            },
            "selected_snapshot": selected,
            "checkpoint": {
                "will_create": checkpoint_will_create,
                "name": checkpoint_name,
                "skip_reason": "project_has_running_emulated_nodes" if blockers else None,
            },
        }, None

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
        "required_privileges": (
            ["Snapshot.Restore", "Snapshot.Allocate"]
            if action == "restore" and plan["checkpoint"]["will_create"]
            else ["Snapshot.Restore"]
            if action == "restore"
            else ["Snapshot.Allocate"]
        ),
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
        response["project_inventory"] = state.get("project_inventory")
        response["impact"] = "Create a project snapshot archive; this does not bundle image files or nested snapshots."
    elif action == "delete":
        selected = plan["selected_snapshot"]
        response["snapshot"] = selected
        response["impact"] = "Irreversibly delete this snapshot archive and its project snapshot entry."
    else:
        response["snapshot"] = plan["selected_snapshot"]
        response["checkpoint"] = plan["checkpoint"]
        response["project_inventory"] = state.get("project_inventory")
        response["runtime"] = {
            "node_count": len(state.get("nodes", [])),
            "emulated_nodes_stopped": sum(
                1
                for node in state.get("nodes", [])
                if node["node_type"] in _ACTIVE_NODE_TYPES and node["status"] == "stopped"
            ),
            "running_emulated_node_count": sum(
                1
                for node in state.get("nodes", [])
                if node["node_type"] in _ACTIVE_NODE_TYPES and node["status"] != "stopped"
            ),
        }
        response["impact"] = (
            "GNS3 will close and reopen the project, replace its current project-files content, "
            "and import the selected snapshot. If explicitly allowed without a checkpoint, closing "
            "running nodes may lose guest state. The archive does not contain images or nested snapshots."
        )
        response["project_runtime_on_reopen"] = {
            "auto_start": project.get("auto_start"),
            "note": "GNS3 preserves the current project's auto_start setting during restore; true may start nodes on reopen.",
        }
        response["payload_readback"] = "GNS3 exposes no API to compare the restored archive contents after import."
        if not plan["checkpoint"]["will_create"]:
            response["high_risk"] = "Explicit allow_without_checkpoint=true permits restore without an automatic checkpoint."
    if reason:
        response["reason"] = reason
    response["limits"] = [
        "GNS3 provides no conditional write token for snapshot actions; state can still race after the final read.",
        "A snapshot contains project files but does not bundle image files or nested snapshots.",
    ]
    if action == "restore":
        response["limits"].append(
            "The confirmation fingerprint covers node/link/drawing metadata and README, not the bytes of every remote compute/project file."
        )
        response["limits"].append(
            "The v3.1.0a7 API exposes no frozen/mutable project field or conditional restore token; remote-compute cleanup failures may be logged without a complete controller-visible proof."
        )
    response["message"] = "Review this exact plan and repeat with confirm=true and its plan_sha256."
    return response


def _restore_context_matches(
    before: dict[str, Any],
    after: dict[str, Any],
    *,
    target_snapshot_id: str,
    checkpoint_record: dict[str, Any] | None,
) -> bool:
    for key in ("project", "project_locked", "nodes", "project_inventory"):
        if before.get(key) != after.get(key):
            return False
    before_records = {item["snapshot_id"]: item for item in before.get("snapshots", [])}
    after_records = {item["snapshot_id"]: item for item in after.get("snapshots", [])}
    if any(after_records.get(snapshot_id) != item for snapshot_id, item in before_records.items()):
        return False
    if target_snapshot_id not in after_records:
        return False
    extra_ids = set(after_records) - set(before_records)
    if checkpoint_record is None:
        return not extra_ids
    checkpoint_id = checkpoint_record["snapshot_id"]
    return extra_ids == {checkpoint_id} and after_records.get(checkpoint_id) == checkpoint_record


async def _observe_restored_project(
    app: "IAppContext",
    project_id: str,
    *,
    target_snapshot_id: str,
    checkpoint_id: str | None,
) -> dict[str, Any]:
    try:
        projects = await asyncio.wait_for(app.gns3.get_projects(), timeout=20)
    except Exception:
        return {"readback_complete": False, "reason": "project_inventory_unavailable"}
    if not isinstance(projects, list):
        return {"readback_complete": False, "reason": "project_inventory_invalid"}
    matches = [
        item
        for item in projects
        if isinstance(item, dict) and _canonical_uuid(item.get("project_id")) == project_id
    ]
    if len(matches) != 1:
        return {"readback_complete": False, "reason": "project_identity_not_unique"}
    status = matches[0].get("status")
    if status != "opened":
        return {
            "readback_complete": False,
            "reason": "project_not_observed_open",
            "project_status": status if isinstance(status, str) else None,
        }
    try:
        nodes, links, drawings, snapshots = await asyncio.wait_for(
            asyncio.gather(
                app.gns3.get_nodes(project_id),
                app.gns3.get_links(project_id),
                app.gns3.get_drawings(project_id),
                app.gns3.get_snapshots(project_id),
            ),
            timeout=60,
        )
    except Exception:
        return {
            "readback_complete": False,
            "reason": "project_inventory_readback_unavailable",
            "project_status": "opened",
        }
    if (
        not all(isinstance(value, list) for value in (nodes, links, drawings, snapshots))
        or len(nodes) > 2000
        or len(links) > 10000
        or len(drawings) > 5000
        or len(snapshots) > _MAX_SNAPSHOTS
        or any(not isinstance(item, dict) for item in nodes + links + drawings + snapshots)
    ):
        return {
            "readback_complete": False,
            "reason": "project_inventory_readback_invalid",
            "project_status": "opened",
        }
    try:
        normalized_snapshots = [_snapshot_record(item, project_id) for item in snapshots]
    except (TypeError, ValueError):
        return {
            "readback_complete": False,
            "reason": "snapshot_inventory_readback_invalid",
            "project_status": "opened",
        }
    snapshot_ids = {item["snapshot_id"] for item in normalized_snapshots}
    return {
        "readback_complete": True,
        "project_status": "opened",
        "node_count": len(nodes),
        "link_count": len(links),
        "drawing_count": len(drawings),
        "snapshot_count": len(snapshots),
        "target_snapshot_present": target_snapshot_id in snapshot_ids,
        "checkpoint_present": checkpoint_id in snapshot_ids if checkpoint_id else None,
    }


async def _snapshot_restore_release_block(
    app: "IAppContext", project_id: str
) -> str | None:
    """Block snapshot restore unless this v3 release has an audited symlink fix."""
    if getattr(app.gns3, "api_version", 3) != 3:
        return None
    from exceptions import GNS3ControllerReleaseFeatureUnsupportedError

    try:
        await app.gns3.require_controller_release_feature("snapshot_restore_symlink_safe")
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _json(
            {
                "status": "blocked",
                "action": "restore",
                "project_id": project_id,
                "reason": "unsupported_controller_release_feature",
                "restore_attempted": False,
                "retry_safe": False,
            }
        )
    return None


async def _restore_snapshot_confirmed(
    app: "IAppContext", project_id: str, plan: dict[str, Any]
) -> str:
    from mutation_policy import MutationPolicyError

    release_block = await _snapshot_restore_release_block(app, project_id)
    if release_block:
        return release_block

    before_state = plan["state"]
    target_snapshot_id = plan["request"]["snapshot_id"]
    checkpoint_id: str | None = None
    checkpoint_record: dict[str, Any] | None = None
    checkpoint_request_succeeded = False
    checkpoint_plan = plan["checkpoint"]

    if checkpoint_plan["will_create"]:
        begin_controller_resource_mutation_action("snapshot_restore_checkpoint")
        try:
            await asyncio.wait_for(
                app.gns3.create_snapshot(project_id, checkpoint_plan["name"]), timeout=185
            )
            checkpoint_request_succeeded = True
        except MutationPolicyError:
            return _json(
                {
                    "status": "blocked",
                    "action": "restore",
                    "project_id": project_id,
                    "reason": "mutation_policy_changed_before_checkpoint",
                    "restore_attempted": False,
                }
            )
        except Exception:
            # A response timeout may occur after GNS3 wrote the checkpoint; reconcile before proceeding.
            pass
        mark_controller_resource_mutation_readback("snapshot_restore_checkpoint")
        try:
            _after_checkpoint_project, after_checkpoint_snapshots, checkpoint_error = await asyncio.wait_for(
                _read_snapshot_inventory(app, project_id), timeout=45
            )
        except asyncio.TimeoutError:
            _after_checkpoint_project, after_checkpoint_snapshots, checkpoint_error = None, None, "snapshot_read_deadline_exceeded"
        except Exception:
            _after_checkpoint_project, after_checkpoint_snapshots, checkpoint_error = None, None, "snapshot_read_failed"
        before_ids = {item["snapshot_id"] for item in before_state["snapshots"]}
        candidates = [
            item
            for item in (after_checkpoint_snapshots or [])
            if item["name"] == checkpoint_plan["name"] and item["snapshot_id"] not in before_ids
        ]
        if (
            checkpoint_error
            or after_checkpoint_snapshots is None
            or len(candidates) != 1
            or not checkpoint_request_succeeded
        ):
            return _json(
                {
                    "status": "checkpoint_outcome_uncertain",
                    "action": "restore",
                    "project_id": project_id,
                    "reason": checkpoint_error
                    or ("checkpoint_response_uncertain" if not checkpoint_request_succeeded else "checkpoint_not_uniquely_observed"),
                    "candidate_snapshot_ids": [item["snapshot_id"] for item in candidates],
                    "checkpoint_request_response_observed": checkpoint_request_succeeded,
                    "restore_attempted": False,
                    "retry_safe": False,
                }
            )
        checkpoint_record = candidates[0]
        checkpoint_id = checkpoint_record["snapshot_id"]

    begin_controller_resource_mutation_action("snapshot_restore")
    try:
        fresh_state, fresh_error = await asyncio.wait_for(
            _read_mutation_state(
                app, project_id, include_nodes=True, include_project_inventory=True
            ),
            timeout=120,
        )
    except asyncio.TimeoutError:
        fresh_state, fresh_error = None, "pre_restore_recheck_deadline_exceeded"
    except Exception:
        fresh_state, fresh_error = None, "pre_restore_recheck_failed"
    if fresh_error or fresh_state is None:
        return _json(
            {
                "status": "checkpoint_created_restore_not_attempted" if checkpoint_id else "blocked",
                "action": "restore",
                "project_id": project_id,
                "checkpoint_snapshot_id": checkpoint_id,
                "reason": fresh_error or "pre_restore_state_unavailable",
                "restore_attempted": False,
                "retry_safe": False,
            }
        )
    if not _restore_context_matches(
        before_state,
        fresh_state,
        target_snapshot_id=target_snapshot_id,
        checkpoint_record=checkpoint_record,
    ):
        return _json(
            {
                "status": "checkpoint_created_restore_not_attempted" if checkpoint_id else "plan_changed",
                "action": "restore",
                "project_id": project_id,
                "checkpoint_snapshot_id": checkpoint_id,
                "reason": "project_or_snapshot_state_changed_before_restore",
                "restore_attempted": False,
                "retry_safe": False,
            }
        )

    request_succeeded = False
    response_project_id: str | None = None
    try:
        response_project = await asyncio.wait_for(
            app.gns3.restore_snapshot(project_id, target_snapshot_id), timeout=185
        )
        request_succeeded = True
        if isinstance(response_project, dict):
            response_project_id = _canonical_uuid(response_project.get("project_id"))
    except MutationPolicyError:
        return _json(
            {
                "status": "checkpoint_created_restore_not_attempted" if checkpoint_id else "blocked",
                "action": "restore",
                "project_id": project_id,
                "checkpoint_snapshot_id": checkpoint_id,
                "reason": "mutation_policy_changed_before_restore",
                "restore_attempted": False,
                "retry_safe": False,
            }
        )
    except Exception:
        # Restore may have closed/replaced files before the response was lost; never retry blindly.
        pass

    mark_controller_resource_mutation_readback("snapshot_restore")
    try:
        readback = await asyncio.wait_for(
            _observe_restored_project(
                app,
                project_id,
                target_snapshot_id=target_snapshot_id,
                checkpoint_id=checkpoint_id,
            ),
            timeout=70,
        )
    except asyncio.TimeoutError:
        readback = {"readback_complete": False, "reason": "restore_readback_deadline_exceeded"}
    except Exception:
        readback = {"readback_complete": False, "reason": "restore_readback_failed"}

    completed = (
        request_succeeded
        and response_project_id == project_id
        and readback.get("readback_complete") is True
        and readback.get("project_status") == "opened"
        and readback.get("target_snapshot_present") is True
        and (checkpoint_id is None or readback.get("checkpoint_present") is True)
    )
    return _json(
        {
            "status": "completed_payload_unverified" if completed else "partial_or_uncertain",
            "action": "restore",
            "project_id": project_id,
            "target_snapshot_id": target_snapshot_id,
            "checkpoint_snapshot_id": checkpoint_id,
            "high_risk_without_checkpoint": checkpoint_id is None,
            "checkpoint_create_response_observed": checkpoint_request_succeeded if checkpoint_id else None,
            "restore_response_observed": request_succeeded,
            "restore_response_project_id_matches": response_project_id == project_id if request_succeeded else None,
            "readback": readback,
            "payload_verified": False,
            "rollback_attempted": False,
            "retry_safe": False,
            "message": (
                (
                    "The project was reopened and inventories were readable, but GNS3 exposes no API to compare the "
                    "restored archive payload. Keep the pre-restore checkpoint for recovery."
                    if checkpoint_id
                    else "The project was reopened and inventories were readable, but no checkpoint exists and GNS3 exposes no API to compare the restored archive payload."
                )
                if completed
                else "Restore outcome may be partial or uncertain. Do not repeat automatically; inspect the project and preserve any checkpoint."
            ),
        }
    )


async def _snapshot_mutation_impl(
    app: "IAppContext",
    *,
    action: str,
    project_id: str,
    snapshot_id: str | None,
    name: str | None,
    confirm: bool,
    expected_plan_sha256: str | None,
    allow_without_checkpoint: bool,
    checkpoint_name: str | None,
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
    elif action == "restore":
        if name is not None:
            return _json({"status": "invalid_arguments", "reason": "name_not_allowed_for_restore"})
        snapshot_id = _canonical_uuid(snapshot_id)
        if snapshot_id is None:
            return _json({"status": "invalid_arguments", "reason": "snapshot_id_must_be_canonical_uuid"})
        if not isinstance(allow_without_checkpoint, bool):
            return _json({"status": "invalid_arguments", "reason": "allow_without_checkpoint_must_be_boolean"})
        if checkpoint_name is not None and not _valid_snapshot_name(checkpoint_name):
            return _json({"status": "invalid_arguments", "reason": "checkpoint_name_unsafe_or_invalid"})
    else:
        return _json({"status": "invalid_arguments", "reason": "unsupported_snapshot_mutation"})

    if action != "restore" and (allow_without_checkpoint or checkpoint_name is not None):
        return _json({"status": "invalid_arguments", "reason": "restore_fields_not_allowed_for_action"})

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

    if action == "restore":
        release_block = await _snapshot_restore_release_block(app, project_id)
        if release_block:
            return release_block

    try:
        state, state_error = await asyncio.wait_for(
            _read_mutation_state(
                app,
                project_id,
                include_nodes=action in {"create", "restore"},
                include_project_inventory=action in {"create", "restore"},
            ),
            timeout=120,
        )
    except asyncio.TimeoutError:
        return _json({"status": "blocked", "reason": "snapshot_preflight_deadline_exceeded"})
    except Exception:
        return _json({"status": "blocked", "reason": "snapshot_preflight_failed"})
    if state_error:
        return _json({"status": "blocked", "reason": state_error, "project_id": project_id})
    assert state is not None

    plan, plan_error = _build_mutation_plan(
        app,
        action=action,
        state=state,
        snapshot_id=snapshot_id,
        name=name,
        allow_without_checkpoint=allow_without_checkpoint,
        checkpoint_name=checkpoint_name,
    )
    if plan_error:
        status = "not_found" if plan_error == "snapshot_not_found" else "blocked"
        response: dict[str, Any] = {"status": status, "reason": plan_error, "project_id": project_id}
        if state.get("create_blockers"):
            response["blockers"] = state["create_blockers"]
        if plan_error == "checkpoint_unavailable_requires_opt_in":
            response["requires_explicit_opt_in"] = True
            response["opt_in_field"] = "allow_without_checkpoint"
            response["message"] = (
                "The project has running emulated nodes, so MCP cannot safely create the pre-restore checkpoint. "
                "Review the risk, then request a new preview with allow_without_checkpoint=true if you accept it."
            )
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

    if action == "restore":
        return await _restore_snapshot_confirmed(app, project_id, plan)

    before_ids = {record["snapshot_id"] for record in state["snapshots"]}
    request_succeeded = False
    try:
        if action == "create":
            await asyncio.wait_for(app.gns3.create_snapshot(project_id, name or ""), timeout=185)
        else:
            await asyncio.wait_for(app.gns3.delete_snapshot(project_id, snapshot_id or ""), timeout=45)
        request_succeeded = True
    except Exception as exc:
        from mutation_policy import MutationPolicyError

        if isinstance(exc, MutationPolicyError):
            return _json({"status": "blocked", "reason": "mutation_policy_changed_before_dispatch"})
        # Reconcile below; a timed-out or lost response must never trigger an automatic retry.
        pass

    mark_controller_resource_mutation_readback(f"snapshot_{action}")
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
    allow_without_checkpoint: bool = False,
    checkpoint_name: str | None = None,
) -> str:
    """Read snapshots, or preview/confirm create, delete, and restore actions."""
    normalized_project_id = _canonical_uuid(project_id)
    if normalized_project_id is None:
        return _json({"status": "invalid_arguments", "reason": "project_id_must_be_canonical_uuid"})

    if action in {"create", "delete", "restore"}:
        return await _snapshot_mutation_impl(
            app,
            action=action,
            project_id=normalized_project_id,
            snapshot_id=snapshot_id,
            name=name,
            confirm=confirm,
            expected_plan_sha256=expected_plan_sha256,
            allow_without_checkpoint=allow_without_checkpoint,
            checkpoint_name=checkpoint_name,
        )
    if action not in {"list", "get"}:
        return _json({"status": "invalid_arguments", "reason": "unsupported_snapshot_read_action"})
    if (
        name is not None
        or confirm
        or expected_plan_sha256 is not None
        or allow_without_checkpoint
        or checkpoint_name is not None
    ):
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
        return _snapshot_list_json(project, snapshots)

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
            "required_privilege": "Snapshot.Audit",
            "project": project,
            "snapshot": selected,
        }
    )
