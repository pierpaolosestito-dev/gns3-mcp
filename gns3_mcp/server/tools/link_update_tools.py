"""Confirmed, conditional single-link updates with bounded read-back."""

import asyncio
import hashlib
import hmac
import json
import re
import secrets
from typing import Any, Dict, List
from urllib.parse import urlsplit
from uuid import UUID

from exceptions import (
    GNS3ApiVersionUnsupportedError,
    GNS3ControllerReleaseFeatureUnsupportedError,
)
from models import LinkAvailableFilter, LinkDetailSnapshot, LinkStylePatch
from mutation_policy import MutationPolicyError, ensure_mutations_allowed
from operation_receipts import mark_link_mutation_readback

_LINK_UPDATE_KEY = secrets.token_bytes(32)
_LINK_UPDATE_DETAIL_MAX_BYTES = 512 * 1024
_LINK_UPDATE_FILTERS_MAX_BYTES = 256 * 1024
_LINK_UPDATE_PROJECTS_MAX_BYTES = 8 * 1024 * 1024
_LINK_UPDATE_OUTPUT_MAX_BYTES = 768 * 1024
_LINK_UPDATE_BODY_MAX_BYTES = 64 * 1024
_LINK_UPDATE_TIMEOUT_SECONDS = 25.0
_LINK_UPDATE_BRANCHES = frozenset(
    {"suspend", "filters", "link_style", "show_filters_icon"}
)
_LINK_UPDATE_CONTROLLER_FIELDS = frozenset(
    {
        "link_id",
        "project_id",
        "link_type",
        "kernel_datapath",
        "capturing",
        "capture_file_name",
        "capture_file_path",
        "capture_compute_id",
        "wireshark",
        "nodes",
        "suspend",
        "link_style",
        "filters",
        "markers",
        "show_filters_icon",
    }
)
_FILTER_TYPES = frozenset(
    {
        "frequency_drop",
        "packet_loss",
        "delay",
        "corrupt",
        "bpf",
        "rate",
        "reorder",
        "gemodel",
        "duplicate",
        "seed",
        "limit",
        "quota",
        "window_drop",
    }
)
# Minimum counts from GNS3 v3.1.0a7 packet_filter_validation.py. The per-link
# capability endpoint supplies the available types, parameter types and maxima.
_FILTER_MIN_PARAMETER_COUNTS = {
    "frequency_drop": 1,
    "packet_loss": 1,
    "delay": 1,
    "corrupt": 1,
    "bpf": 1,
    "rate": 1,
    "reorder": 1,
    "gemodel": 1,
    "duplicate": 1,
    "seed": 1,
    "limit": 1,
    "quota": 2,
    "window_drop": 3,
}
_INTEGER_TEXT = re.compile(r"^[+-]?[0-9]+$")
_STRONG_ETAG = re.compile(r'^"[\x21\x23-\x7e\x80-\xff]*"$')
_RATE_VALUE = re.compile(r"^([0-9]+)(bit|kbit|mbit|gbit|bps|kbps|mbps)$", re.IGNORECASE)
_RATE_UNITS = {
    "bit": 1,
    "kbit": 1000,
    "mbit": 1000**2,
    "gbit": 1000**3,
    "bps": 8,
    "kbps": 8000,
    "mbps": 8000 * 1000,
}
_DELAY_DISTRIBUTIONS = frozenset({"uniform", "normal", "pareto", "paretonormal"})


def _canonical_uuid(value: str, field: str) -> str:
    try:
        normalized = str(UUID(value))
    except (ValueError, TypeError, AttributeError) as exc:
        raise ValueError(f"{field} must be a canonical UUID") from exc
    if normalized != value:
        raise ValueError(f"{field} must be a canonical UUID")
    return normalized


def _safe_server_identity(gns3: Any) -> str:
    base_url = getattr(gns3, "base_url", None)
    if not isinstance(base_url, str) or not base_url:
        return "unknown-controller"
    try:
        parsed = urlsplit(base_url)
        hostname = parsed.hostname
        port = parsed.port
    except ValueError:
        return "unknown-controller"
    if not parsed.scheme or not hostname:
        return "unknown-controller"
    host = hostname.casefold()
    if ":" in host:
        host = f"[{host}]"
    return f"{parsed.scheme.casefold()}://{host}{f':{port}' if port is not None else ''}"


def _fingerprint(value: Any) -> str:
    canonical = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    return hmac.new(_LINK_UPDATE_KEY, canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _safe_detail(raw: Any, project_id: str, link_id: str) -> tuple[LinkDetailSnapshot, bool]:
    if not isinstance(raw, dict) or set(raw).difference(_LINK_UPDATE_CONTROLLER_FIELDS):
        raise ValueError("link detail schema mismatch")
    if _canonical_uuid(raw.get("link_id"), "link_id") != link_id:
        raise ValueError("link identity mismatch")
    returned_project = raw.get("project_id")
    if returned_project is not None and _canonical_uuid(returned_project, "project_id") != project_id:
        raise ValueError("project identity mismatch")
    markers = raw.get("markers", {})
    if markers is not None and (not isinstance(markers, dict) or len(markers) > 64):
        raise ValueError("link marker container is invalid")
    safe_fields = {
        key: raw[key]
        for key in _LINK_UPDATE_CONTROLLER_FIELDS
        if key not in {"capture_file_path", "markers"} and key in raw
    }
    detail = LinkDetailSnapshot.model_validate(safe_fields)
    if detail.nodes is None or len(detail.nodes) != 2:
        raise ValueError("link endpoint inventory is incomplete")
    for endpoint in detail.nodes:
        _canonical_uuid(endpoint.node_id, "node_id")
    return detail, bool(markers)


async def _read_link_update_snapshot(
    gns3: Any,
    project_id: str,
    link_id: str,
    *,
    include_filter_capabilities: bool,
) -> dict[str, Any]:
    projects = await gns3.get_projects(max_response_bytes=_LINK_UPDATE_PROJECTS_MAX_BYTES)
    if not isinstance(projects, list):
        raise ValueError("project inventory is incomplete")
    matching_projects: list[dict[str, Any]] = []
    seen_project_ids: set[str] = set()
    for project in projects:
        if not isinstance(project, dict) or not isinstance(project.get("project_id"), str):
            raise ValueError("project inventory contains an invalid record")
        current_id = _canonical_uuid(project["project_id"], "project_id")
        if current_id in seen_project_ids:
            raise ValueError("project inventory contains duplicate IDs")
        seen_project_ids.add(current_id)
        if current_id == project_id:
            matching_projects.append(project)
    if len(matching_projects) != 1:
        raise ValueError("project is missing or ambiguous in controller inventory")
    project_record = matching_projects[0]
    status = project_record.get("status")
    if not isinstance(status, str):
        raise ValueError("project status is not available")
    locked = await gns3.get_project_locked(project_id, max_response_bytes=1024)
    if type(locked) is not bool:
        raise ValueError("project lock state is unavailable")

    raw_link, etag = await gns3.get_link_with_etag(
        project_id,
        link_id,
        max_response_bytes=_LINK_UPDATE_DETAIL_MAX_BYTES,
    )
    detail, markers_present = _safe_detail(raw_link, project_id, link_id)
    if (
        not isinstance(etag, str)
        or len(etag) > 512
        or _STRONG_ETAG.fullmatch(etag) is None
    ):
        etag = None

    capabilities: list[LinkAvailableFilter] = []
    if include_filter_capabilities:
        raw_capabilities = await gns3.get_link_available_filters(
            project_id,
            link_id,
            max_response_bytes=_LINK_UPDATE_FILTERS_MAX_BYTES,
        )
        if not isinstance(raw_capabilities, list) or len(raw_capabilities) > 64:
            raise ValueError("link filter capabilities are incomplete")
        capabilities = [LinkAvailableFilter.model_validate(item) for item in raw_capabilities]
        names = [capability.type for capability in capabilities]
        if (
            len(set(names)) != len(names)
            or any(name not in _FILTER_TYPES for name in names)
            or any(
                len({parameter.name for parameter in capability.parameters})
                != len(capability.parameters)
                for capability in capabilities
            )
            or any(
                parameter.minimum is not None
                and parameter.maximum is not None
                and parameter.minimum > parameter.maximum
                for capability in capabilities
                for parameter in capability.parameters
            )
        ):
            raise ValueError("link filter capabilities do not match the supported schema")

    return {
        "server": _safe_server_identity(gns3),
        "project": {
            "project_id": project_id,
            "name": project_record.get("name") if isinstance(project_record.get("name"), str) else None,
            "status": status,
            "locked": locked,
        },
        "link": detail,
        "etag": etag,
        "markers_present": markers_present,
        "filter_capabilities": capabilities,
    }


def _detail_projection(detail: LinkDetailSnapshot) -> dict[str, Any]:
    return detail.model_dump(mode="json", exclude_none=True, exclude_unset=True)


def _style_projection(detail: LinkDetailSnapshot) -> dict[str, Any]:
    if detail.link_style is None:
        return {}
    return detail.link_style.model_dump(mode="json", exclude_none=True, exclude_unset=True)


def _prepare_style_change(
    current: LinkDetailSnapshot, requested: LinkStylePatch | dict[str, Any]
) -> tuple[dict[str, Any], dict[str, Any]]:
    patch = requested if isinstance(requested, LinkStylePatch) else LinkStylePatch.model_validate(requested, strict=True)
    patch_fields = patch.model_dump(mode="json", exclude_unset=True)
    if not patch_fields:
        raise ValueError("link_style must contain at least one style field")
    effective = _style_projection(current)
    for key, value in patch_fields.items():
        if value is None:
            effective.pop(key, None)
        else:
            effective[key] = value
    return patch_fields, effective


def _prepare_filters(
    requested: dict[str, list[Any]], capabilities: list[LinkAvailableFilter]
) -> tuple[dict[str, list[Any]], dict[str, list[Any]], list[str]]:
    if not isinstance(requested, dict) or len(requested) > 13:
        raise ValueError("filters must be an object with at most 13 filter types")
    capability_by_type = {item.type: item for item in capabilities}
    configured: dict[str, list[Any]] = {}
    for filter_type, values in requested.items():
        if not isinstance(filter_type, str) or filter_type not in _FILTER_TYPES:
            raise ValueError("filters contains an unsupported filter type")
        capability = capability_by_type.get(filter_type)
        if capability is None:
            raise ValueError(f"filter type {filter_type} is not available on this link")
        if not isinstance(values, list) or len(values) > 5:
            raise ValueError(f"filter {filter_type} must contain a bounded parameter list")
        minimum_count = _FILTER_MIN_PARAMETER_COUNTS.get(filter_type)
        maximum_count = len(capability.parameters)
        if minimum_count is None or (values and not minimum_count <= len(values) <= maximum_count):
            raise ValueError(f"filter {filter_type} has an unsupported parameter count")
        if maximum_count > 16:
            raise ValueError("controller filter descriptor exceeds the parameter limit")
        normalized_values: list[Any] = []
        for index, (value, parameter) in enumerate(zip(values, capability.parameters, strict=True)):
            if type(value) is int:
                parsed_integer = value
                safe_value: int | str = value
            elif isinstance(value, str) and len(value) <= 4096:
                safe_value = value
                parsed_integer = None
                if parameter.type.casefold() in {"int", "integer"}:
                    if _INTEGER_TEXT.fullmatch(value.strip()) is None:
                        raise ValueError(f"filter {filter_type} parameter {index + 1} must be an integer")
                    parsed_integer = int(value.strip())
            else:
                raise ValueError(f"filter {filter_type} parameters must be integers or strings")

            parameter_type = parameter.type.casefold()
            if parameter_type in {"int", "integer"}:
                if parsed_integer is None:
                    raise ValueError(f"filter {filter_type} parameter {index + 1} must be an integer")
                if parameter.minimum is not None and parsed_integer < parameter.minimum:
                    raise ValueError(f"filter {filter_type} parameter {index + 1} is below its controller minimum")
                if parameter.maximum is not None and parsed_integer > parameter.maximum:
                    raise ValueError(f"filter {filter_type} parameter {index + 1} is above its controller maximum")
            elif parameter_type in {"str", "text", "string"}:
                if not isinstance(value, str):
                    raise ValueError(f"filter {filter_type} parameter {index + 1} must be text")
                if filter_type == "rate":
                    match = _RATE_VALUE.fullmatch(value.strip())
                    if match is None or int(match.group(1)) * _RATE_UNITS[match.group(2).casefold()] > 100 * 1000**3:
                        raise ValueError("rate must be a nonnegative integer with a supported bit-rate unit up to 100gbit")
                if filter_type == "delay" and index == 2 and value.strip():
                    if value.strip().casefold() not in _DELAY_DISTRIBUTIONS:
                        raise ValueError("delay distribution must be uniform, normal, pareto or paretonormal")
                if filter_type == "bpf" and len(value.splitlines()) > 32:
                    raise ValueError("BPF filter accepts at most 32 expression lines")
            else:
                raise ValueError("controller reported an unsupported link-filter parameter type")
            normalized_values.append(safe_value.strip("\n ") if isinstance(safe_value, str) else safe_value)
        configured[filter_type] = normalized_values

    try:
        if len(json.dumps(configured, ensure_ascii=False, allow_nan=False).encode("utf-8")) > _LINK_UPDATE_BODY_MAX_BYTES:
            raise ValueError("filters request exceeds the bounded update body size")
    except (TypeError, ValueError) as exc:
        if isinstance(exc, ValueError) and str(exc).startswith("filters request"):
            raise
        raise ValueError("filters request is not valid finite JSON") from exc

    active: dict[str, list[Any]] = {}
    for filter_type, values in configured.items():
        if not values:
            continue
        if filter_type == "delay":
            if values[0] == 0:
                if len(values) >= 2 and values[1] == 0:
                    continue
                raise ValueError("delay latency cannot be zero unless jitter is also zero")
            active[filter_type] = values
        elif filter_type == "window_drop":
            active[filter_type] = values
        elif values[0] != 0 and values[0] != "":
            active[filter_type] = values

    if "reorder" in active and "delay" not in active:
        raise ValueError("reorder requires an active delay filter")
    if "gemodel" in active and "packet_loss" in active:
        raise ValueError("gemodel and packet_loss cannot be active together")
    window = active.get("window_drop", [])
    if len(window) >= 4 and int(window[3]) < int(window[1]):
        raise ValueError("window_drop period must be greater than or equal to its outage")
    delay = active.get("delay", [])
    if len(delay) >= 3 and isinstance(delay[2], str) and delay[2].strip() and int(delay[1]) <= 0:
        raise ValueError("delay distribution requires jitter greater than zero")

    side_effects = ["filters replaces the complete current filter map; omitted filters are removed"]
    if "window_drop" in active:
        side_effects.append(
            "including window_drop reapplies its single-outage schedule from the moment of this update"
        )
    return configured, active, side_effects


def _filter_projection(filters: dict[str, list[Any]] | None) -> dict[str, list[Any]]:
    if filters is None:
        return {}
    projected: dict[str, list[Any]] = {}
    for name, values in filters.items():
        if not isinstance(name, str) or not isinstance(values, list):
            raise ValueError("controller returned an invalid filter configuration")
        normalized: list[Any] = []
        for value in values:
            if isinstance(value, str):
                normalized.append(value.strip("\n "))
            elif type(value) is int:
                normalized.append(value)
            else:
                raise ValueError("controller returned an unsupported packet-filter value type")
        projected[name] = normalized
    return projected


def _branch_value(detail: LinkDetailSnapshot, branch: str) -> Any:
    if branch == "suspend":
        return detail.suspend
    if branch == "filters":
        return _filter_projection(detail.filters)
    if branch == "link_style":
        return _style_projection(detail)
    if branch == "show_filters_icon":
        return detail.show_filters_icon
    raise ValueError("unsupported link update branch")


def _update_plan(
    snapshot: dict[str, Any],
    branch: str,
    requested_value: Any,
    effective_value: Any,
    side_effects: list[str],
) -> tuple[dict[str, Any], list[str]]:
    project = snapshot["project"]
    detail: LinkDetailSnapshot = snapshot["link"]
    blockers: list[str] = []
    if project["status"].casefold() not in {"opened", "open"}:
        blockers.append("The target project is not open; no link update can be applied.")
    if project["locked"] is not False:
        blockers.append("The target project lock state is not observed as unlocked.")
    if snapshot["etag"] is None:
        blockers.append("GNS3 did not provide an ETag; a conditional link update cannot be guaranteed.")

    no_op = False
    if branch == "filters":
        no_op = _filter_projection(detail.filters) == effective_value and "window_drop" not in effective_value
    else:
        current = _branch_value(detail, branch)
        no_op = current is not None and current == effective_value
    plan = {
        "server": snapshot["server"],
        "project": project,
        "link": _detail_projection(detail),
        "etag": snapshot["etag"],
        "branch": branch,
        "requested": requested_value,
        "effective": effective_value,
        "filter_capabilities": [item.model_dump(mode="json") for item in snapshot["filter_capabilities"]],
        "side_effects": side_effects,
        "no_op": no_op,
    }
    return plan, blockers


def _json_result(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    if len(encoded.encode("utf-8")) > _LINK_UPDATE_OUTPUT_MAX_BYTES:
        return json.dumps(
            {
                "status": "invalid_response",
                "failure_category": "link_update_output_over_limit",
            },
            separators=(",", ":"),
        )
    return encoded


def _preview_result(
    plan: dict[str, Any],
    plan_sha256: str,
    *,
    status: str,
    message: str,
    blockers: list[str] | None = None,
) -> str:
    return _json_result(
        {
            "status": status,
            "message": message,
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "project": plan["project"],
            "link_before": plan["link"],
            "update": {plan["branch"]: plan["effective"]},
            "update_semantics": plan["side_effects"],
            "etag_available": plan["etag"] is not None,
            "blockers": blockers or [],
            "plan_sha256": plan_sha256,
            "confirmation_required": status == "ready_for_confirmation",
            "next_action": (
                "Repeat with confirm=true and this exact expected_plan_sha256."
                if status == "ready_for_confirmation"
                else None
            ),
        }
    )


def _same_branch_value(detail: LinkDetailSnapshot, branch: str, expected: Any) -> bool:
    return _branch_value(detail, branch) == expected


async def _readback(
    gns3: Any, project_id: str, link_id: str, *, include_filter_capabilities: bool
) -> dict[str, Any]:
    return await asyncio.wait_for(
        _read_link_update_snapshot(
            gns3,
            project_id,
            link_id,
            include_filter_capabilities=include_filter_capabilities,
        ),
        timeout=_LINK_UPDATE_TIMEOUT_SECONDS,
    )


def _update_outcome(
    *,
    status: str,
    message: str,
    plan: dict[str, Any],
    controller_acknowledged: bool,
    response_status: int | None = None,
    error_type: str | None = None,
    observed: Any = None,
    readback_error_type: str | None = None,
) -> str:
    return _json_result(
        {
            "status": status,
            "message": message,
            "target": {
                "project_id": plan["project"]["project_id"],
                "link_id": plan["link"]["link_id"],
            },
            "branch": plan["branch"],
            "requested": plan["effective"],
            "observed": observed,
            "controller_acknowledged": controller_acknowledged,
            "http_status": response_status,
            "error_type": error_type,
            "readback_error_type": readback_error_type,
            "next_action": (
                "Request a fresh preview before trying again."
                if status in {"failed", "stale_plan"}
                else "Inspect the exact link before retrying."
                if status == "partial_or_uncertain"
                else None
            ),
        }
    )


async def link_update_plan_impl(
    gns3: Any,
    project_id: str,
    link_id: str,
    *,
    suspend: bool | None = None,
    filters: Dict[str, List[Any]] | None = None,
    link_style: LinkStylePatch | dict[str, Any] | None = None,
    show_filters_icon: bool | None = None,
    confirm: bool = False,
    expected_plan_sha256: str | None = None,
) -> str:
    """Preview, conditionally update, then reconcile exactly one link update branch."""
    project_uuid = _canonical_uuid(project_id, "project_id")
    link_uuid = _canonical_uuid(link_id, "link_id")
    if type(confirm) is not bool:
        raise ValueError("confirm must be a boolean")
    supplied = {
        "suspend": suspend,
        "filters": filters,
        "link_style": link_style,
        "show_filters_icon": show_filters_icon,
    }
    selected = [(name, value) for name, value in supplied.items() if value is not None]
    if len(selected) != 1:
        raise ValueError("update requires exactly one of suspend, filters, link_style, or show_filters_icon")
    branch, raw_value = selected[0]
    if branch not in _LINK_UPDATE_BRANCHES:
        raise ValueError("unsupported link update branch")
    if branch in {"suspend", "show_filters_icon"} and type(raw_value) is not bool:
        raise ValueError(f"{branch} must be a boolean")
    if branch == "filters" and not isinstance(raw_value, dict):
        raise ValueError("filters must be an object")

    try:
        snapshot = await _readback(
            gns3,
            project_uuid,
            link_uuid,
            include_filter_capabilities=branch == "filters",
        )
        if snapshot["link"].project_id is not None and snapshot["link"].project_id != project_uuid:
            raise ValueError("link project identity mismatch")
        request_value: Any
        effective_value: Any
        side_effects: list[str] = []
        if branch == "filters":
            request_value, effective_value, side_effects = _prepare_filters(
                raw_value, snapshot["filter_capabilities"]
            )
        elif branch == "link_style":
            request_value, effective_value = _prepare_style_change(snapshot["link"], raw_value)
            side_effects.append(
                "style fields are merged with the observed style so omitted properties remain unchanged"
            )
        else:
            request_value = raw_value
            effective_value = raw_value

        plan, blockers = _update_plan(snapshot, branch, request_value, effective_value, side_effects)
        if branch == "show_filters_icon":
            try:
                await gns3.require_controller_release_feature("link_show_filters_icon")
            except GNS3ApiVersionUnsupportedError:
                blockers.append("unsupported_api_version_feature")
            except GNS3ControllerReleaseFeatureUnsupportedError:
                blockers.append("unsupported_controller_release_feature")
        plan_sha256 = _fingerprint(plan)
    except asyncio.TimeoutError:
        return _json_result({"status": "timed_out", "failure_category": "link_update_preflight_timeout"})
    except Exception as exc:
        status_code = getattr(getattr(exc, "response", None), "status_code", None)
        if status_code in {403, 404}:
            return _json_result(
                {
                    "status": "blocked",
                    "failure_category": "link_update_target_unavailable",
                    "http_status": status_code,
                }
            )
        return _json_result(
            {
                "status": "blocked",
                "failure_category": "link_update_preflight_failed",
                "error_type": type(exc).__name__,
            }
        )

    if blockers:
        message = (
            "No PUT was sent because show_filters_icon requires GNS3 API v3 controller release 3.1.0a3 or later."
            if "unsupported_controller_release_feature" in blockers
            else "No PUT was sent because show_filters_icon requires GNS3 API v3."
            if "unsupported_api_version_feature" in blockers
            else "No link update can be applied until the project is open and unlocked and the ETag is available."
        )
        return _preview_result(
            plan,
            plan_sha256,
            status="blocked",
            message=message,
            blockers=blockers,
        )
    if plan["no_op"]:
        return _preview_result(
            plan,
            plan_sha256,
            status="already_satisfied",
            message="The requested state is already observed; no PUT is needed.",
        )
    if not confirm:
        return _preview_result(
            plan,
            plan_sha256,
            status="ready_for_confirmation",
            message="Review the exact link and update effect, then confirm this fingerprint to apply one conditional PUT.",
        )
    if (
        not isinstance(expected_plan_sha256, str)
        or re.fullmatch(r"[a-fA-F0-9]{64}", expected_plan_sha256) is None
    ):
        return _preview_result(
            plan,
            plan_sha256,
            status="confirmation_required",
            message="No mutation was sent; provide the exact 64-character plan fingerprint returned by preview.",
        )
    if not hmac.compare_digest(expected_plan_sha256.casefold(), plan_sha256):
        return _preview_result(
            plan,
            plan_sha256,
            status="plan_changed",
            message="The ETag, link state, project state, filter capabilities or requested update changed; no PUT was sent.",
        )

    # Re-read the project lock, link and ETag immediately before dispatch.
    try:
        fresh_snapshot = await _readback(
            gns3,
            project_uuid,
            link_uuid,
            include_filter_capabilities=branch == "filters",
        )
        if fresh_snapshot["link"].project_id is not None and fresh_snapshot["link"].project_id != project_uuid:
            raise ValueError("link project identity mismatch during recheck")
        if branch == "filters":
            fresh_request, fresh_effective, fresh_effects = _prepare_filters(
                raw_value, fresh_snapshot["filter_capabilities"]
            )
        elif branch == "link_style":
            fresh_request, fresh_effective = _prepare_style_change(fresh_snapshot["link"], raw_value)
            fresh_effects = side_effects
        else:
            fresh_request, fresh_effective, fresh_effects = raw_value, raw_value, side_effects
        fresh_plan, fresh_blockers = _update_plan(
            fresh_snapshot, branch, fresh_request, fresh_effective, fresh_effects
        )
        if branch == "show_filters_icon":
            try:
                await gns3.require_controller_release_feature("link_show_filters_icon")
            except GNS3ApiVersionUnsupportedError:
                fresh_blockers.append("unsupported_api_version_feature")
            except GNS3ControllerReleaseFeatureUnsupportedError:
                fresh_blockers.append("unsupported_controller_release_feature")
        fresh_sha256 = _fingerprint(fresh_plan)
    except asyncio.TimeoutError:
        return _preview_result(
            plan,
            plan_sha256,
            status="blocked",
            message="No PUT was sent because the final bounded recheck timed out.",
            blockers=["final_recheck_timeout"],
        )
    except Exception as exc:
        return _preview_result(
            plan,
            plan_sha256,
            status="blocked",
            message="No PUT was sent because the final bounded recheck failed.",
            blockers=[type(exc).__name__],
        )
    if fresh_blockers:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="No PUT was sent because the project or link no longer satisfies the preconditions.",
            blockers=fresh_blockers,
        )
    if not hmac.compare_digest(fresh_sha256, expected_plan_sha256.casefold()):
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="plan_changed",
            message="The project, link, ETag, filter capabilities or effective update changed during the final recheck; no PUT was sent.",
        )
    if fresh_plan["no_op"]:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="already_satisfied",
            message="The requested state is already observed; no PUT was sent.",
        )

    try:
        ensure_mutations_allowed("conditional link update")
    except MutationPolicyError:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="The server mutation policy blocked this link update before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except ValueError:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="The configured mutation policy is invalid; no link update was sent.",
            blockers=["invalid_mutation_policy"],
        )

    changes = {branch: fresh_plan["effective"]}
    controller_acknowledged = False
    response_status: int | None = None
    error_type: str | None = None
    request_cancelled: asyncio.CancelledError | None = None
    try:
        response, _response_etag = await asyncio.wait_for(
            gns3.update_link_with_etag(
                project_uuid,
                link_uuid,
                changes,
                if_match=fresh_snapshot["etag"],
                max_response_bytes=_LINK_UPDATE_DETAIL_MAX_BYTES,
            ),
            timeout=_LINK_UPDATE_TIMEOUT_SECONDS,
        )
        controller_acknowledged = True
        if not isinstance(response, dict):
            error_type = "InvalidLinkUpdateResponse"
        elif response.get("link_id") is not None and response.get("link_id") != link_uuid:
            error_type = "LinkUpdateIdentityMismatch"
        elif response.get("project_id") is not None and response.get("project_id") != project_uuid:
            error_type = "LinkUpdateProjectMismatch"
    except MutationPolicyError:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="The server mutation policy blocked the conditional PUT before dispatch.",
            blockers=["mutation_policy_read_only"],
        )
    except GNS3ApiVersionUnsupportedError:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message="No PUT was sent because show_filters_icon requires GNS3 API v3.",
            blockers=["unsupported_api_version_feature"],
        )
    except GNS3ControllerReleaseFeatureUnsupportedError:
        return _preview_result(
            fresh_plan,
            fresh_sha256,
            status="blocked",
            message=(
                "No PUT was sent because show_filters_icon requires GNS3 controller release 3.1.0a3 or later."
            ),
            blockers=["unsupported_controller_release_feature"],
        )
    except asyncio.CancelledError as exc:
        request_cancelled = exc
        error_type = type(exc).__name__
    except Exception as exc:
        error_type = type(exc).__name__
        response_status = getattr(getattr(exc, "response", None), "status_code", None)

    readback_task = asyncio.create_task(
        _readback(
            gns3,
            project_uuid,
            link_uuid,
            include_filter_capabilities=branch == "filters",
        )
    )
    mark_link_mutation_readback(None)
    try:
        final_snapshot = await asyncio.wait_for(
            asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
        )
    except asyncio.CancelledError as exc:
        try:
            reconciled = await asyncio.wait_for(
                asyncio.shield(readback_task), timeout=_LINK_UPDATE_TIMEOUT_SECONDS + 1
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            mark_link_mutation_readback(None)
        else:
            mark_link_mutation_readback(
                _same_branch_value(reconciled["link"], branch, fresh_plan["effective"])
            )
        raise request_cancelled or exc
    except Exception as exc:
        if request_cancelled is not None:
            mark_link_mutation_readback(None)
            raise request_cancelled
        return _update_outcome(
            status="partial_or_uncertain",
            message="The conditional PUT may have been applied, but bounded read-back failed. Inspect the exact link before retrying.",
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            readback_error_type=type(exc).__name__,
        )
    mark_link_mutation_readback(
        _same_branch_value(final_snapshot["link"], branch, fresh_plan["effective"])
    )
    if request_cancelled is not None:
        raise request_cancelled

    observed_value = _branch_value(final_snapshot["link"], branch)
    if response_status == 412:
        return _update_outcome(
            status="stale_plan",
            message="GNS3 rejected the conditional PUT because the link ETag changed; no retry was sent. Review the observed link and request a new preview.",
            plan=fresh_plan,
            controller_acknowledged=False,
            response_status=response_status,
            error_type=error_type,
            observed=observed_value,
        )
    if _same_branch_value(final_snapshot["link"], branch, fresh_plan["effective"]):
        return _update_outcome(
            status="completed",
            message=(
                "The requested link configuration was verified by bounded read-back. "
                "For window_drop, read-back confirms the filter configuration but cannot observe its runtime timer."
                if branch == "filters" and "window_drop" in fresh_plan["effective"]
                else "The requested link update was verified by bounded read-back."
            ),
            plan=fresh_plan,
            controller_acknowledged=controller_acknowledged,
            response_status=response_status,
            error_type=error_type,
            observed=observed_value,
        )

    before_value = _branch_value(fresh_snapshot["link"], branch)
    if not controller_acknowledged and observed_value == before_value and response_status is not None and 400 <= response_status < 500:
        return _update_outcome(
            status="failed",
            message="GNS3 rejected the update and read-back shows the target branch unchanged; no retry was sent.",
            plan=fresh_plan,
            controller_acknowledged=False,
            response_status=response_status,
            error_type=error_type,
            observed=observed_value,
        )
    return _update_outcome(
        status="partial_or_uncertain",
        message="The observed link branch differs from the requested update. Inspect it before making another change; no automatic retry or rollback was attempted.",
        plan=fresh_plan,
        controller_acknowledged=controller_acknowledged,
        response_status=response_status,
        error_type=error_type,
        observed=observed_value,
    )
