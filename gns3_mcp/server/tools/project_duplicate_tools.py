"""Guarded native project duplication for GNS3."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING, Any
from uuid import UUID

from mutation_policy import MutationPolicyError
from tools.snapshot_tools import _ACTIVE_NODE_TYPES, _ALWAYS_RUNNING_NODE_TYPES

if TYPE_CHECKING:
    from interfaces import IGns3Client


_PLAN_KEY = secrets.token_bytes(32)
_DUPLICATE_LOCK = asyncio.Lock()
_WINDOWS_DEVICE = re.compile(r"^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$", re.IGNORECASE)
_MAX_STATE_BYTES = 16 * 1024 * 1024


def _json(data: dict[str, Any]) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False)


def _fingerprint(plan: dict[str, Any]) -> str:
    canonical = json.dumps(
        plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("utf-8")
    return hmac.new(_PLAN_KEY, canonical, hashlib.sha256).hexdigest()


def _valid_name(value: Any) -> bool:
    return (
        isinstance(value, str)
        and 1 <= len(value) <= 128
        and value[0].isalnum()
        and value[-1].isalnum()
        and all(char.isalnum() or char in " ._-" for char in value)
        and value not in {".", ".."}
        and not value.endswith((".", " "))
        and _WINDOWS_DEVICE.fullmatch(value) is None
    )


def _blocked(reason: str) -> str:
    return _json(
        {
            "status": "blocked",
            "operation": "project.duplicate",
            "reason": reason,
            "created": False,
            "message": "No duplicate request was sent. Resolve the prerequisite and request a fresh preview.",
        }
    )


async def _build_plan(
    gns3: "IGns3Client", project_id: str, name: str, reset_mac_addresses: bool
) -> tuple[dict[str, Any] | None, str | None]:
    try:
        projects = await asyncio.wait_for(gns3.get_projects(), timeout=20)
    except Exception as exc:
        return None, f"project_inventory_unavailable:{type(exc).__name__}"
    if not isinstance(projects, list) or len(projects) > 10000:
        return None, "project_inventory_invalid_or_over_limit"

    visible_projects: list[dict[str, str]] = []
    visible_ids: set[str] = set()
    for item in projects:
        if not isinstance(item, dict):
            return None, "project_inventory_invalid"
        raw_id, raw_name, raw_status = item.get("project_id"), item.get("name"), item.get("status")
        if not isinstance(raw_id, str) or not isinstance(raw_name, str) or not isinstance(raw_status, str):
            return None, "project_inventory_invalid"
        try:
            canonical_id = str(UUID(raw_id))
        except (ValueError, TypeError, AttributeError):
            return None, "project_inventory_invalid"
        if canonical_id != raw_id or canonical_id in visible_ids:
            return None, "project_inventory_duplicate_or_noncanonical_ids"
        visible_ids.add(canonical_id)
        visible_projects.append(
            {"project_id": canonical_id, "name": raw_name, "status": raw_status}
        )

    source_matches = [item for item in visible_projects if item["project_id"] == project_id]
    if len(source_matches) != 1:
        return None, "source_project_not_found_or_ambiguous"
    source = source_matches[0]
    if source["status"] != "opened":
        return None, "source_project_must_already_be_open"
    if source["name"].casefold() == name.casefold():
        return None, "destination_name_must_differ_from_source"
    if any(item["name"].casefold() == name.casefold() for item in visible_projects):
        return None, "destination_name_already_visible"

    try:
        locked = await asyncio.wait_for(gns3.get_project_locked(project_id), timeout=15)
    except Exception as exc:
        return None, f"project_lock_unavailable:{type(exc).__name__}"
    if type(locked) is not bool:
        return None, "project_lock_unknown"
    if locked:
        return None, "source_project_locked"

    try:
        nodes, links, drawings, snapshots, readme = await asyncio.wait_for(
            asyncio.gather(
                gns3.get_nodes(project_id),
                gns3.get_links(project_id),
                gns3.get_drawings(project_id),
                gns3.get_snapshots(project_id),
                gns3.get_project_readme_state(project_id, max_bytes=1024 * 1024),
            ),
            timeout=60,
        )
    except Exception as exc:
        return None, f"source_inventory_unavailable:{type(exc).__name__}"

    if (
        not isinstance(nodes, list)
        or len(nodes) > 2000
        or not isinstance(links, list)
        or len(links) > 10000
        or not isinstance(drawings, list)
        or len(drawings) > 5000
        or not isinstance(snapshots, list)
        or len(snapshots) > 500
    ):
        return None, "source_inventory_invalid_or_over_limit"
    if (
        not isinstance(readme, tuple)
        or len(readme) != 2
        or type(readme[0]) is not bool
        or not isinstance(readme[1], str)
    ):
        return None, "source_readme_state_invalid"

    seen_node_ids: set[str] = set()
    emulated_stopped = 0
    always_running = 0
    for node in nodes:
        if not isinstance(node, dict):
            return None, "source_node_inventory_invalid"
        raw_node_id, node_type, status = node.get("node_id"), node.get("node_type"), node.get("status")
        if not isinstance(raw_node_id, str) or not isinstance(node_type, str) or not isinstance(status, str):
            return None, "source_node_runtime_unknown"
        try:
            node_id = str(UUID(raw_node_id))
        except (ValueError, TypeError, AttributeError):
            return None, "source_node_inventory_invalid"
        if node_id != raw_node_id or node_id in seen_node_ids:
            return None, "source_node_inventory_duplicate_or_noncanonical_ids"
        seen_node_ids.add(node_id)
        if node_type in _ACTIVE_NODE_TYPES:
            if status != "stopped":
                return None, "source_has_running_or_unknown_emulated_node"
            emulated_stopped += 1
        elif node_type in _ALWAYS_RUNNING_NODE_TYPES:
            if status not in {"started", "stopped"}:
                return None, "source_has_unknown_always_running_node_state"
            always_running += 1
        else:
            return None, "source_has_node_type_with_unknown_runtime_semantics"

    source_record = next(item for item in projects if item.get("project_id") == project_id)
    state = {
        "source_project": {
            key: source_record.get(key)
            for key in (
                "project_id", "name", "status", "path", "filename", "auto_start", "auto_open", "auto_close"
            )
            if key in source_record
        },
        "project_locked": locked,
        "nodes": nodes,
        "links": links,
        "drawings": drawings,
        "snapshots": snapshots,
        "readme": {"exists": readme[0], "content": readme[1]},
        "visible_projects": visible_projects,
    }
    try:
        encoded_state = json.dumps(
            state, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        ).encode("utf-8")
    except (TypeError, ValueError, UnicodeEncodeError):
        return None, "source_inventory_not_canonicalizable"
    if len(encoded_state) > _MAX_STATE_BYTES:
        return None, "source_inventory_exceeds_fingerprint_limit"
    source_fingerprint = hmac.new(_PLAN_KEY, encoded_state, hashlib.sha256).hexdigest()

    return {
        "operation": "project.duplicate",
        "server": getattr(gns3, "base_url", None),
        "source": {"project_id": project_id, "name": source["name"], "status": source["status"]},
        "destination_name": name,
        "reset_mac_addresses": reset_mac_addresses,
        "source_state_fingerprint": source_fingerprint,
        "visible_project_ids": sorted(visible_ids),
        "inventory": {
            "node_count": len(nodes),
            "link_count": len(links),
            "drawing_count": len(drawings),
            "snapshot_count": len(snapshots),
            "readme_present": readme[0],
            "emulated_nodes_stopped": emulated_stopped,
            "always_running_nodes": always_running,
        },
    }, None


def _preview(plan: dict[str, Any], fingerprint: str, status: str = "preview", message: str | None = None) -> str:
    return _json(
        {
            "status": status,
            "operation": plan["operation"],
            "source_project": plan["source"],
            "destination": {
                "requested_name": plan["destination_name"],
                "name_available_in_visible_inventory": True,
                "reset_mac_addresses": plan["reset_mac_addresses"],
            },
            "inventory": plan["inventory"],
            "required_privileges": [
                "Project.Audit",
                "Project.Allocate",
                "Node.Audit",
                "Link.Audit",
                "Drawing.Audit",
                "Snapshot.Audit",
            ],
            "privilege_notes": [
                "Project.Allocate must be granted at /projects or on a resource pool containing the source project."
            ],
            "confirmation_required": True,
            "plan_sha256": fingerprint,
            "effects": [
                "GNS3 creates one project through its native duplicate route and regenerates project/topology IDs.",
                "MCP project selection is unchanged; this action does not open or select the duplicate.",
                "GNS3 preserves the source resource-pool memberships when duplicating it.",
            ],
            "limits": [
                "Base images are not duplicated; image references remain external dependencies.",
                "Project file bytes outside the README are not part of the confirmation fingerprint.",
                "The name check is not an atomic reservation; GNS3 may rename a concurrent collision.",
                "Read-back verifies project identity/status, not every copied file byte or remote-compute asset.",
                "GNS3 may use a local fast copy or an export/import fallback depending on compute placement.",
            ],
            "message": message or "Review the source, destination, runtime, and MAC behavior; nothing was duplicated.",
            "next_action": "Repeat with confirm=True and the exact plan_sha256 from this preview.",
        }
    )


async def project_duplicate_impl(
    gns3: "IGns3Client",
    *,
    project_id: str | None,
    name: str | None,
    reset_mac_addresses: bool,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Guard, apply, and reconcile one native GNS3 project duplication."""
    if project_id is None or name is None:
        return _blocked("source_project_id_and_destination_name_required")
    try:
        normalized_id = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError):
        return _blocked("source_project_id_must_be_a_uuid")
    if normalized_id != project_id:
        return _blocked("source_project_id_must_be_canonical")
    if not _valid_name(name):
        return _blocked("destination_name_must_be_a_safe_project_name")
    if type(reset_mac_addresses) is not bool:
        return _blocked("reset_mac_addresses_must_be_boolean")

    plan, reason = await _build_plan(gns3, project_id, name, reset_mac_addresses)
    if reason or plan is None:
        return _blocked(reason or "project_duplicate_preflight_unknown")
    fingerprint = _fingerprint(plan)
    if not confirm:
        return _preview(plan, fingerprint)
    if expected_plan_sha256 is None:
        return _preview(
            plan,
            fingerprint,
            status="confirmation_required",
            message="The duplicate needs the exact fingerprint from its latest preview.",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return _blocked("expected_plan_sha256_must_be_64_hex_characters")
    if not hmac.compare_digest(expected_plan_sha256.casefold(), fingerprint):
        return _preview(
            plan,
            fingerprint,
            status="plan_changed",
            message="The source inventory, lock, or visible project-name set changed; nothing was duplicated.",
        )

    try:
        await asyncio.wait_for(_DUPLICATE_LOCK.acquire(), timeout=5)
    except asyncio.TimeoutError:
        return _blocked("another_project_duplicate_is_in_progress")
    try:
        latest, latest_reason = await _build_plan(gns3, project_id, name, reset_mac_addresses)
        if latest_reason or latest is None:
            return _blocked(latest_reason or "project_duplicate_recheck_unknown")
        latest_fingerprint = _fingerprint(latest)
        if not hmac.compare_digest(expected_plan_sha256.casefold(), latest_fingerprint):
            return _preview(
                latest,
                latest_fingerprint,
                status="plan_changed",
                message="The final source/lock/name recheck changed; no duplicate request was sent.",
            )

        response_project: dict[str, Any] | None = None
        request_error: str | None = None
        try:
            response_project = await asyncio.wait_for(
                gns3.duplicate_project(
                    project_id,
                    name,
                    reset_mac_addresses=reset_mac_addresses,
                    timeout=300.0,
                ),
                timeout=305,
            )
        except MutationPolicyError:
            return _json(
                {
                    "status": "blocked",
                    "operation": "project.duplicate",
                    "reason": "mutation_policy_read_only",
                    "created": False,
                    "message": "GNS3_MCP_MUTATION_POLICY blocked the duplicate before the request was sent.",
                    "retry_safe": True,
                }
            )
        except Exception as exc:
            request_error = type(exc).__name__

        response_id = response_project.get("project_id") if isinstance(response_project, dict) else None
        if isinstance(response_id, str):
            try:
                canonical_response_id = str(UUID(response_id))
            except (ValueError, TypeError, AttributeError):
                canonical_response_id = None
            if canonical_response_id != response_id or response_id == project_id:
                response_id = None
        else:
            response_id = None

        try:
            projects_after = await asyncio.wait_for(gns3.get_projects(), timeout=20)
            if not isinstance(projects_after, list) or len(projects_after) > 10000:
                raise ValueError("invalid project inventory")
            after_records: list[dict[str, str]] = []
            seen_ids: set[str] = set()
            for item in projects_after:
                if not isinstance(item, dict):
                    raise ValueError("invalid project record")
                raw_id, raw_name, raw_status = item.get("project_id"), item.get("name"), item.get("status")
                if not isinstance(raw_id, str) or not isinstance(raw_name, str) or not isinstance(raw_status, str):
                    raise ValueError("invalid project identity")
                canonical_id = str(UUID(raw_id))
                if canonical_id != raw_id or canonical_id in seen_ids:
                    raise ValueError("duplicate or noncanonical project ID")
                seen_ids.add(canonical_id)
                after_records.append(
                    {"project_id": canonical_id, "name": raw_name, "status": raw_status}
                )
        except Exception as exc:
            return _json(
                {
                    "status": "partial_or_uncertain",
                    "operation": "project.duplicate",
                    "source_project_id": project_id,
                    "requested_name": name,
                    "returned_project_id": response_id,
                    "request_error_type": request_error,
                    "verification_error_type": type(exc).__name__,
                    "message": "GNS3 may have created a duplicate, but the project list could not verify it. Inspect GNS3 before retrying.",
                    "retry_safe": False,
                }
            )

        if response_id is None:
            original_ids = set(plan["visible_project_ids"])
            candidates = [
                item
                for item in after_records
                if item["project_id"] not in original_ids
                and item["name"].casefold() == name.casefold()
            ]
            return _json(
                {
                    "status": "partial_or_uncertain" if candidates or request_error else "unknown",
                    "operation": "project.duplicate",
                    "source_project_id": project_id,
                    "requested_name": name,
                    "candidate_project_ids": [item["project_id"] for item in candidates],
                    "request_error_type": request_error,
                    "message": "The request did not return a verifiable project ID. Inspect the candidates and GNS3 before retrying.",
                    "retry_safe": False,
                }
            )

        target_matches = [item for item in after_records if item["project_id"] == response_id]
        if len(target_matches) != 1:
            return _json(
                {
                    "status": "partial_or_uncertain",
                    "operation": "project.duplicate",
                    "source_project_id": project_id,
                    "returned_project_id": response_id,
                    "requested_name": name,
                    "request_error_type": request_error,
                    "message": "GNS3 returned a project ID that is not uniquely visible after the request. Inspect GNS3 before retrying.",
                    "retry_safe": False,
                }
            )

        target = target_matches[0]
        if target["name"] != name:
            return _json(
                {
                    "status": "partial_or_uncertain",
                    "operation": "project.duplicate",
                    "source_project_id": project_id,
                    "project_id": response_id,
                    "requested_name": name,
                    "actual_name": target["name"],
                    "project_status": target["status"],
                    "message": "GNS3 created a project but changed the requested name. The project was left in place; inspect it before retrying.",
                    "retry_safe": False,
                }
            )

        source_after = next((item for item in after_records if item["project_id"] == project_id), None)
        status = "success" if request_error is None and target["status"] == "closed" else "success_with_warning"
        warning = None
        if request_error is not None:
            warning = "The API request raised an error, but the returned project ID and list identity were verified."
        elif target["status"] != "closed":
            warning = "The duplicate is visible but is not closed as expected; MCP selection was not changed."
        elif source_after is None or source_after["status"] != "opened":
            status = "success_with_warning"
            warning = "The duplicate is visible, but the source project status changed during duplication."
        return _json(
            {
                "status": status,
                "operation": "project.duplicate",
                "source_project_id": project_id,
                "project": target,
                "verification": "project_id_name_and_status_read_back",
                "content_verification": "not_available_for_all_project_files",
                "mcp_selection_changed": False,
                "warning": warning,
                "message": "The duplicate identity is visible in GNS3. Open it explicitly before managing its topology.",
                "retry_safe": False,
            }
        )
    finally:
        _DUPLICATE_LOCK.release()
