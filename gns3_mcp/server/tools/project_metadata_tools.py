"""Read and conditionally update allowlisted GNS3 project metadata."""

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import TYPE_CHECKING
from uuid import UUID

from models import ProjectMetadataChanges, ProjectMetadataSnapshot, is_safe_project_name

if TYPE_CHECKING:
    from interfaces import IGns3Client

_PROJECT_METADATA_PLAN_KEY = secrets.token_bytes(32)
_PROJECT_INVENTORY_MAX_BYTES = 8 * 1024 * 1024
_PROJECT_INVENTORY_MAX_RECORDS = 5_000


def _canonical_project_id(project_id: str) -> str:
    try:
        normalized = str(UUID(project_id))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError("project_id must be a canonical UUID") from exc
    if normalized != project_id:
        raise ValueError("project_id must be a canonical UUID")
    return normalized


def _variables_summary(snapshot: ProjectMetadataSnapshot) -> dict:
    return {
        "status": snapshot.variables_state,
        "count": snapshot.variable_count,
        "configured_value_count": snapshot.configured_variable_count,
        "values_redacted": True,
    }


def _metadata_fingerprint(plan: dict) -> str:
    canonical = json.dumps(
        plan,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(
        _PROJECT_METADATA_PLAN_KEY,
        canonical.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _metadata_plan(
    gns3: "IGns3Client",
    project_id: str,
    snapshot: ProjectMetadataSnapshot,
    changes: ProjectMetadataChanges,
    rename_preflight: dict,
) -> dict:
    return {
        "server": getattr(gns3, "base_url", "unknown"),
        "project_id": project_id,
        "before": snapshot.metadata.model_dump(),
        "changes": changes.model_dump(exclude_unset=True),
        "etag": snapshot.etag,
        "variables_state": snapshot.variables_state,
        "variable_count": snapshot.variable_count,
        "configured_variable_count": snapshot.configured_variable_count,
        "project_filename_matches_name": snapshot.project_filename_matches_name,
        "rename_preflight": rename_preflight,
    }


def _metadata_plan_preview(
    plan: dict,
    snapshot: ProjectMetadataSnapshot,
    plan_sha256: str | None,
    *,
    status: str = "preview",
    blocker: str | None = None,
) -> str:
    effects = ["Update the listed allowlisted project metadata fields"]
    if plan["changes"].get("name") not in (None, snapshot.metadata.name):
        effects.append(
            "GNS3 renames the project's .gns3 topology file to match the new project name"
        )
    response = {
        "status": status,
        "dry_run": True,
        "target": {
            "project_id": plan["project_id"],
            "project_name": snapshot.metadata.name,
            "project_status": snapshot.metadata.status,
        },
        "before": snapshot.metadata.model_dump(),
        "changes": plan["changes"],
        "variables_summary": _variables_summary(snapshot),
        "etag_available": snapshot.etag is not None,
        "effects": effects,
        "project_file_preflight": plan["rename_preflight"],
        "caveats": [
            "GNS3 has no rollback for project metadata updates.",
            "The project ETag covers metadata, but is not a lock against unrelated clients after the final read.",
            "GNS3 project.updated notifications include the full project representation; updates are blocked when variable values are configured or their state is unknown.",
            "The project API has no atomic reservation for a new project name or .gns3 filename; another client can create a collision after preflight.",
        ],
        "plan_sha256": plan_sha256,
        "message": "No project metadata was changed.",
    }
    if blocker:
        response["status"] = "blocked"
        response["blocker"] = blocker
        if blocker in {
            "configured_project_variables_would_be_broadcast_by_project_updated",
            "project_variables_state_unknown",
        }:
            response["next_action"] = (
                "Do not update metadata through MCP while project variables are present or unknown. "
                "Resolve the upstream notification redaction limitation first."
            )
        elif blocker == "rename_project_name_collision":
            response["next_action"] = "Choose a project name that is not used by another visible project."
        elif blocker == "rename_target_topology_file_exists":
            response["next_action"] = "Choose a name whose .gns3 file does not already exist in this project."
        else:
            response["next_action"] = (
                "Verify the project and its topology file in GNS3, then request a fresh metadata preview."
            )
    else:
        response["next_action"] = (
            "Review the before state and changes, then repeat with confirm=True and "
            "expected_plan_sha256 set to this exact plan_sha256."
        )
    return json.dumps(response, indent=2, ensure_ascii=False)


def _update_blocker(snapshot: ProjectMetadataSnapshot) -> str | None:
    if snapshot.etag is None:
        return "project_etag_missing_or_invalid"
    if snapshot.variables_state == "values_present":
        return "configured_project_variables_would_be_broadcast_by_project_updated"
    if snapshot.variables_state != "empty":
        return "project_variables_state_unknown"
    return None


async def _rename_preflight(
    gns3: "IGns3Client",
    project_id: str,
    snapshot: ProjectMetadataSnapshot,
    changes: ProjectMetadataChanges,
) -> tuple[dict, str | None]:
    """Boundedly check uniqueness and source/target files for a project rename."""
    change_values = changes.model_dump(exclude_unset=True)
    requested_name = change_values.get("name")
    if requested_name is None or requested_name == snapshot.metadata.name:
        return {"status": "not_required"}, None
    if not is_safe_project_name(requested_name):
        return {"status": "invalid_name"}, "rename_name_not_safe"
    if snapshot.project_filename_matches_name is not True:
        return {"status": "current_filename_unknown_or_inconsistent"}, (
            "rename_current_topology_file_unverified"
        )

    try:
        projects = await asyncio.wait_for(
            gns3.get_projects(max_response_bytes=_PROJECT_INVENTORY_MAX_BYTES),
            timeout=20,
        )
    except Exception as exc:
        return {"status": "project_inventory_unavailable", "failure_category": type(exc).__name__}, (
            "rename_project_inventory_unavailable"
        )
    if (
        not isinstance(projects, list)
        or len(projects) > _PROJECT_INVENTORY_MAX_RECORDS
    ):
        return {"status": "project_inventory_invalid_or_over_limit"}, (
            "rename_project_inventory_invalid_or_over_limit"
        )

    seen_ids: set[str] = set()
    current_records: list[dict] = []
    collision = False
    for item in projects:
        if not isinstance(item, dict):
            return {"status": "project_inventory_invalid"}, "rename_project_inventory_invalid"
        raw_id, raw_name = item.get("project_id"), item.get("name")
        if not isinstance(raw_id, str) or not isinstance(raw_name, str) or len(raw_name) > 1024:
            return {"status": "project_inventory_invalid"}, "rename_project_inventory_invalid"
        try:
            canonical_id = str(UUID(raw_id))
        except (ValueError, TypeError, AttributeError):
            return {"status": "project_inventory_invalid"}, "rename_project_inventory_invalid"
        if canonical_id != raw_id or canonical_id in seen_ids:
            return {"status": "project_inventory_invalid"}, "rename_project_inventory_invalid"
        seen_ids.add(canonical_id)
        if canonical_id == project_id:
            current_records.append(item)
        elif raw_name.casefold() == requested_name.casefold():
            collision = True

    if len(current_records) != 1 or current_records[0].get("name") != snapshot.metadata.name:
        return {"status": "current_project_not_reconciled"}, "rename_project_state_unverified"
    if collision:
        return {"status": "project_name_collision"}, "rename_project_name_collision"

    try:
        source_exists = await asyncio.wait_for(
            gns3.project_topology_file_exists(project_id, snapshot.metadata.name),
            timeout=10,
        )
        target_exists = await asyncio.wait_for(
            gns3.project_topology_file_exists(project_id, requested_name), timeout=10
        )
    except Exception as exc:
        return {"status": "topology_file_check_unavailable", "failure_category": type(exc).__name__}, (
            "rename_topology_file_check_unavailable"
        )
    if type(source_exists) is not bool or type(target_exists) is not bool:
        return {"status": "topology_file_check_invalid"}, "rename_topology_file_check_invalid"
    if not source_exists:
        return {"status": "current_topology_file_missing"}, "rename_current_topology_file_missing"
    if target_exists:
        return {"status": "target_topology_file_exists"}, "rename_target_topology_file_exists"
    return {
        "status": "ready",
        "project_name_collision": False,
        "source_topology_file": "present",
        "target_topology_file": "absent",
    }, None


def _requested_values_observed(
    snapshot: ProjectMetadataSnapshot, changes: dict
) -> bool:
    current = snapshot.metadata.model_dump()
    return all(current.get(key) == value for key, value in changes.items())


def _error_result(project_id: str, exc: Exception) -> str:
    response = {
        "status": "error",
        "project_id": project_id,
        "failure_category": type(exc).__name__,
    }
    status_code = getattr(getattr(exc, "response", None), "status_code", None)
    if type(status_code) is int:
        response["http_status"] = status_code
    return json.dumps(response, indent=2)


async def project_metadata_impl(
    gns3: "IGns3Client",
    action: str,
    project_id: str,
    changes: ProjectMetadataChanges | None = None,
    *,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Read safe project metadata or preview/apply an ETag-conditional update."""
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

    if action not in {"get", "update"}:
        return json.dumps(
            {"status": "invalid_action", "valid_actions": ["get", "update"]}, indent=2
        )
    if type(confirm) is not bool:
        return json.dumps({"status": "invalid_input", "field": "confirm"}, indent=2)
    if action == "get" and (changes is not None or confirm or expected_plan_sha256 is not None):
        return json.dumps(
            {"status": "invalid_input", "reason": "get_does_not_accept_update_fields"},
            indent=2,
        )
    if action == "update" and not isinstance(changes, ProjectMetadataChanges):
        return json.dumps(
            {
                "status": "invalid_input",
                "field": "changes",
                "reason": "provide a validated non-empty allowlisted ProjectMetadataChanges object",
            },
            indent=2,
        )
    change_values = changes.model_dump(exclude_unset=True) if changes is not None else {}
    if "name" in change_values and not is_safe_project_name(change_values["name"]):
        return json.dumps(
            {
                "status": "invalid_input",
                "field": "changes.name",
                "reason": "name_must_be_a_safe_project_name",
            },
            indent=2,
        )

    try:
        snapshot = await gns3.get_project_metadata(normalized_id)
    except Exception as exc:
        return _error_result(normalized_id, exc)

    if action == "get":
        return json.dumps(
            {
                "status": "available",
                "project": snapshot.metadata.model_dump(),
                "variables_summary": _variables_summary(snapshot),
                "etag_available": snapshot.etag is not None,
                "project_filename_matches_name": snapshot.project_filename_matches_name,
            },
            indent=2,
            ensure_ascii=False,
        )

    blocker = _update_blocker(snapshot)
    if blocker:
        rename_preflight = {"status": "not_checked_due_to_update_guard"}
    else:
        rename_preflight, blocker = await _rename_preflight(
            gns3, normalized_id, snapshot, changes
        )
    plan = _metadata_plan(gns3, normalized_id, snapshot, changes, rename_preflight)
    if blocker:
        return _metadata_plan_preview(plan, snapshot, None, blocker=blocker)

    plan_sha256 = _metadata_fingerprint(plan)
    if not confirm:
        return _metadata_plan_preview(plan, snapshot, plan_sha256)
    if expected_plan_sha256 is None:
        return _metadata_plan_preview(
            plan,
            snapshot,
            plan_sha256,
            status="confirmation_required",
        )
    if not isinstance(expected_plan_sha256, str) or re.fullmatch(
        r"[a-fA-F0-9]{64}", expected_plan_sha256
    ) is None:
        return json.dumps(
            {
                "status": "invalid_input",
                "project_id": normalized_id,
                "reason": "expected_plan_sha256_must_be_64_hex_characters",
            },
            indent=2,
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _metadata_plan_preview(
            plan,
            snapshot,
            plan_sha256,
            status="plan_changed",
        )

    update_error: Exception | None = None
    try:
        await gns3.update_project_metadata(
            normalized_id,
            changes,
            if_match=snapshot.etag,
        )
    except Exception as exc:
        update_error = exc

    try:
        readback = await gns3.get_project_metadata(normalized_id)
    except Exception as exc:
        return json.dumps(
            {
                "status": "uncertain",
                "project_id": normalized_id,
                "update_error_category": type(update_error).__name__ if update_error else None,
                "readback_error_category": type(exc).__name__,
                "message": "Do not retry blindly; inspect project metadata in GNS3 first.",
            },
            indent=2,
        )

    values_observed = _requested_values_observed(readback, change_values)
    rename_requested = (
        "name" in change_values and change_values["name"] != snapshot.metadata.name
    )
    rename_file_status = "not_requested"
    if rename_requested:
        if readback.project_filename_matches_name is False:
            rename_file_status = "filename_mismatch"
        elif readback.project_filename_matches_name is not True:
            rename_file_status = "filename_state_unknown"
        else:
            try:
                target_file_exists = await asyncio.wait_for(
                    gns3.project_topology_file_exists(
                        normalized_id, change_values["name"]
                    ),
                    timeout=10,
                )
            except Exception:
                rename_file_status = "target_file_check_unknown"
            else:
                if type(target_file_exists) is not bool:
                    rename_file_status = "target_file_check_unknown"
                else:
                    rename_file_status = "verified" if target_file_exists else "target_file_missing"

    rename_reconciled = not rename_requested or rename_file_status == "verified"
    if update_error is None and values_observed and rename_reconciled:
        result_status = "success"
    elif update_error is None and values_observed and rename_requested:
        result_status = "rename_not_reconciled"
    elif update_error is None:
        result_status = "request_succeeded_but_readback_differs"
    elif values_observed and rename_reconciled:
        result_status = "requested_values_observed_after_request_error"
    elif (
        readback.etag == snapshot.etag
        and readback.metadata.model_dump() == snapshot.metadata.model_dump()
    ):
        result_status = "not_applied"
    else:
        result_status = "partial_or_concurrent_change"

    result = {
        "status": result_status,
        "project_id": normalized_id,
        "project": readback.metadata.model_dump(),
        "variables_summary": _variables_summary(readback),
        "requested_changes_observed": values_observed,
        "project_filename_matches_name": readback.project_filename_matches_name,
        "rename_file_status": rename_file_status,
        "update_error_category": type(update_error).__name__ if update_error else None,
        "message": (
            "Review the read-back before retrying; GNS3 does not provide rollback."
            if result_status != "success"
            else "The requested project metadata values were read back after the update."
        ),
    }
    return json.dumps(result, indent=2, ensure_ascii=False)
