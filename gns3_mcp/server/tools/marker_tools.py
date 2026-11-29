"""Bounded read-only inventory of GNS3 traffic-insight markers."""

from __future__ import annotations

import asyncio
import json
import re
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

from models import MarkerDefinitionSnapshot, ProjectTrafficMarkerSnapshot, TrafficMarkerSnapshot

if TYPE_CHECKING:
    from interfaces import IGns3Client

_MARKER_RESPONSE_MAX_BYTES = 2 * 1024 * 1024
_PROJECT_MARKER_MAX_RECORDS = 5_000
_LINK_MARKER_MAX_RECORDS = 128
_DEFINITION_MAX_RECORDS = 256
_MARKER_OUTPUT_MAX_BYTES = 2 * 1024 * 1024
_READ_TIMEOUT_SECONDS = 20.0
_MARKER_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,38}$")
_DEFINITION_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,31}$")


def _canonical_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a canonical UUID")
    try:
        canonical = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if canonical != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return canonical


def _marker_name(value: Any) -> str:
    if not isinstance(value, str) or _MARKER_NAME.fullmatch(value) is None:
        raise ValueError("GNS3 returned a marker name outside the supported safe format")
    return value


def _definition_name(value: Any) -> str:
    if not isinstance(value, str) or _DEFINITION_NAME.fullmatch(value) is None:
        raise ValueError("GNS3 returned a definition name outside the supported safe format")
    return value


def _parse_link_markers(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _LINK_MARKER_MAX_RECORDS
        or any(not isinstance(name, str) or not isinstance(value, dict) for name, value in raw.items())
    ):
        raise ValueError("GNS3 link marker inventory is invalid or exceeds its record bound")
    result: list[dict[str, Any]] = []
    for raw_name, raw_marker in raw.items():
        name = _marker_name(raw_name)
        marker = TrafficMarkerSnapshot.model_validate(raw_marker)
        if marker.capture_node_id is not None:
            _canonical_uuid(marker.capture_node_id, "capture_node_id")
        if marker.inherited_from is not None:
            _marker_name(marker.inherited_from)
        result.append({"marker_name": name, **marker.model_dump(exclude_none=True)})
    return sorted(result, key=lambda item: str(item["marker_name"]))


def _parse_project_markers(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _PROJECT_MARKER_MAX_RECORDS
        or any(not isinstance(key, str) or not isinstance(value, dict) for key, value in raw.items())
    ):
        raise ValueError("GNS3 project marker inventory is invalid or exceeds its record bound")
    result: list[dict[str, Any]] = []
    for raw_key, raw_marker in raw.items():
        parts = raw_key.split("/", 1)
        if len(parts) != 2:
            raise ValueError("GNS3 project marker key has an invalid shape")
        link_id = _canonical_uuid(parts[0], "link_id")
        name = _marker_name(parts[1])
        marker = ProjectTrafficMarkerSnapshot.model_validate(raw_marker)
        if _canonical_uuid(marker.link_id, "link_id") != link_id:
            raise ValueError("GNS3 project marker key and payload link IDs disagree")
        if marker.node_id is not None:
            _canonical_uuid(marker.node_id, "node_id")
        if marker.capture_node_id is not None:
            _canonical_uuid(marker.capture_node_id, "capture_node_id")
        if marker.inherited_from is not None:
            _marker_name(marker.inherited_from)
        result.append(
            {
                "link_id": link_id,
                "marker_name": name,
                **marker.model_dump(exclude={"link_id"}, exclude_none=True),
            }
        )
    return sorted(result, key=lambda item: (str(item["link_id"]), str(item["marker_name"])))


def _parse_definitions(raw: object) -> list[dict[str, Any]]:
    if (
        not isinstance(raw, dict)
        or len(raw) > _DEFINITION_MAX_RECORDS
        or any(not isinstance(name, str) or not isinstance(value, dict) for name, value in raw.items())
    ):
        raise ValueError("GNS3 marker definitions are invalid or exceed their record bound")
    result: list[dict[str, Any]] = []
    for raw_name, raw_definition in raw.items():
        name = _definition_name(raw_name)
        definition = MarkerDefinitionSnapshot.model_validate(raw_definition)
        link_ids = [_canonical_uuid(item, "link_id") for item in definition.link_ids]
        if len(set(link_ids)) != len(link_ids):
            raise ValueError("GNS3 marker definition contains duplicate link IDs")
        result.append(
            {
                "definition_name": name,
                **definition.model_dump(exclude={"link_ids"}, exclude_none=True),
                "link_ids": sorted(link_ids),
            }
        )
    return sorted(result, key=lambda item: str(item["definition_name"]))


def _json_result(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > _MARKER_OUTPUT_MAX_BYTES:
        return json.dumps(
            {"status": "invalid_response", "failure_category": "marker_output_over_limit"},
            separators=(",", ":"),
        )
    return encoded


def _error(status: str, category: str) -> str:
    return json.dumps(
        {"status": status, "failure_category": category},
        separators=(",", ":"),
    )


async def _read_marker_inventory(
    gns3: "IGns3Client",
    action: Literal["link", "project", "definitions"],
    project_id: str,
    link_id: str | None,
) -> str:
    if action not in {"link", "project", "definitions"}:
        raise ValueError("unsupported marker inventory action")
    if action == "link" and link_id is None:
        raise ValueError("link_id is required for action='link'")
    if action != "link" and link_id is not None:
        raise ValueError("link_id is only accepted for action='link'")

    try:
        raw = await asyncio.wait_for(
            gns3.get_link_markers(
                project_id,
                link_id or "",
                max_response_bytes=_MARKER_RESPONSE_MAX_BYTES,
            )
            if action == "link"
            else gns3.get_project_markers(
                project_id, max_response_bytes=_MARKER_RESPONSE_MAX_BYTES
            )
            if action == "project"
            else gns3.get_project_marker_definitions(
                project_id, max_response_bytes=_MARKER_RESPONSE_MAX_BYTES
            ),
            timeout=_READ_TIMEOUT_SECONDS,
        )

        if action == "link":
            inventory = _parse_link_markers(raw)
        elif action == "project":
            inventory = _parse_project_markers(raw)
        else:
            inventory = _parse_definitions(raw)

        target: dict[str, str] = {"project_id": project_id}
        if link_id is not None:
            target["link_id"] = link_id
        return _json_result(
            {
                "status": "ok",
                "action": action,
                "target": target,
                "count": len(inventory),
                "items": inventory,
                "snapshot_atomic": False,
                "limits": {
                    "response_bytes": _MARKER_RESPONSE_MAX_BYTES,
                    "project_records": _PROJECT_MARKER_MAX_RECORDS,
                    "link_markers": _LINK_MARKER_MAX_RECORDS,
                    "definitions": _DEFINITION_MAX_RECORDS,
                    "output_bytes": _MARKER_OUTPUT_MAX_BYTES,
                },
            }
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_inventory_timeout")
    except (TypeError, ValueError) as exc:
        category = (
            "marker_inventory_exceeded_response_limit"
            if type(exc).__name__ == "GNS3ResponseTooLargeError"
            else "marker_inventory_schema_mismatch"
        )
        return _error("invalid_response", category)
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code == 403:
            privilege = "link_audit_privilege_required" if action == "link" else "project_audit_privilege_required"
            return _error("forbidden", privilege)
        if status_code == 404:
            category = (
                "link_not_found_or_project_not_open"
                if action == "link"
                else "marker_project_not_found"
            )
            return _error("not_found", category)
        if type(exc).__name__ == "GNS3ResponseTooLargeError":
            return _error("invalid_response", "marker_inventory_exceeded_response_limit")
        return _error("read_error", type(exc).__name__)


async def link_markers_inventory_impl(
    gns3: "IGns3Client",
    action: Literal["link", "project", "definitions"],
    project_id: str,
    link_id: str | None = None,
) -> str:
    """Read bounded, typed marker inventory for one link, a project, or its definitions."""
    if action not in {"link", "project", "definitions"}:
        return _error("invalid_input", "unsupported_marker_action")
    if action == "link" and link_id is None:
        return _error("invalid_input", "link_id_required")
    if action != "link" and link_id is not None:
        return _error("invalid_input", "link_id_not_allowed_for_action")
    try:
        project_uuid = _canonical_uuid(project_id, "project_id")
        link_uuid = _canonical_uuid(link_id, "link_id") if link_id is not None else None
    except ValueError as exc:
        return _error("invalid_input", "invalid_target_uuid")
    try:
        return await asyncio.wait_for(
            _read_marker_inventory(gns3, action, project_uuid, link_uuid),
            timeout=_READ_TIMEOUT_SECONDS + 5,
        )
    except asyncio.TimeoutError:
        return _error("timed_out", "marker_inventory_deadline")
